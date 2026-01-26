package dnstt

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const (
	// smux streams will be closed after this much time without receiving data
	idleTimeout = 2 * time.Minute

	// How to set the TTL field in Answer resource records
	responseTTL = 60

	// How long we may wait for downstream data before sending an empty response
	maxResponseDelay = 1 * time.Second

	// Maximum UDP payload size (1280 - 40 - 8 for IPv6 MTU minus headers)
	maxUDPPayload = 1232
)

// base32Encoding is a base32 encoding without padding
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// min returns the minimum of two ints
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// record represents a DNS message appropriate for a response to a previously
// received query, along with metadata necessary for sending the response
type record struct {
	Resp     *dns.Message
	Addr     net.Addr
	ClientID turbotunnel.ClientID
}

// DNSListener implements internet.Listener for DNS tunnel server
type DNSListener struct {
	dnsConn     net.PacketConn
	ttConn      *turbotunnel.QueuePacketConn
	kcpListener *kcp.Listener
	handler     internet.ConnHandler
	config      *Config
	domain      dns.Name
	privkey     []byte
	localAddr   net.Addr
	closed      chan struct{}
	wg          sync.WaitGroup
	ctx         context.Context
}

// Addr returns the listener's network address
func (l *DNSListener) Addr() net.Addr {
	return l.localAddr
}

// Close closes the listener
func (l *DNSListener) Close() error {
	select {
	case <-l.closed:
		return nil
	default:
		close(l.closed)
	}

	if l.dnsConn != nil {
		_ = l.dnsConn.Close()
	}
	if l.kcpListener != nil {
		_ = l.kcpListener.Close()
	}

	l.wg.Wait()
	return nil
}

// responseFor processes a DNS query and extracts the tunnel payload
// Returns a response message and the extracted payload
func responseFor(query *dns.Message, domain dns.Name) (*dns.Message, []byte) {
	resp := &dns.Message{
		ID:       query.ID,
		Flags:    0x8000, // QR = 1, RCODE = no error
		Question: query.Question,
	}

	if query.Flags&0x8000 != 0 {
		// QR != 0, this is not a query. Don't send a response
		return nil, nil
	}

	// Check for EDNS(0) support
	payloadSize := 0
	for _, rr := range query.Additional {
		if rr.Type != dns.RRTypeOPT {
			continue
		}
		if len(resp.Additional) != 0 {
			// More than one OPT RR
			resp.Flags |= dns.RcodeFormatError
			return resp, nil
		}
		resp.Additional = append(resp.Additional, dns.RR{
			Name:  dns.Name{},
			Type:  dns.RRTypeOPT,
			Class: 4096, // responder's UDP payload size
			TTL:   0,
			Data:  []byte{},
		})
		additional := &resp.Additional[0]

		version := (rr.TTL >> 16) & 0xff
		if version != 0 {
			resp.Flags |= dns.ExtendedRcodeBadVers & 0xf
			additional.TTL = (dns.ExtendedRcodeBadVers >> 4) << 24
			return resp, nil
		}

		payloadSize = int(rr.Class)
	}
	if payloadSize < 512 {
		payloadSize = 512
	}

	// There must be exactly one question
	if len(query.Question) != 1 {
		resp.Flags |= dns.RcodeFormatError
		return resp, nil
	}
	question := query.Question[0]

	// Check if the name ends in our domain
	prefix, ok := question.Name.TrimSuffix(domain)
	if !ok {
		// Not authoritative for this name
		resp.Flags |= dns.RcodeNameError
		return resp, nil
	}
	resp.Flags |= 0x0400 // AA = 1

	if query.Opcode() != 0 {
		// Only support OPCODE == QUERY
		resp.Flags |= dns.RcodeNotImplemented
		return resp, nil
	}

	if question.Type != dns.RRTypeTXT {
		// Only support QTYPE == TXT
		resp.Flags |= dns.RcodeNameError
		return resp, nil
	}

	// Decode the base32-encoded payload from the domain prefix
	encoded := bytes.ToUpper(bytes.Join(prefix, nil))
	payload := make([]byte, base32Encoding.DecodedLen(len(encoded)))
	n, err := base32Encoding.Decode(payload, encoded)
	if err != nil {
		// Base32 error
		resp.Flags |= dns.RcodeNameError
		return resp, nil
	}
	payload = payload[:n]

	// Require minimum payload size
	if payloadSize < maxUDPPayload {
		resp.Flags |= dns.RcodeFormatError
		return resp, nil
	}

	return resp, payload
}

// nextPacket reads the next length-prefixed packet from r, ignoring padding.
// The prefixing scheme: L < 0xe0 means data packet of L bytes.
// L >= 0xe0 means padding of (L - 0xe0) bytes.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	eof := func(err error) error {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}

	for {
		prefix, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if prefix >= 224 {
			// Padding
			paddingLen := prefix - 224
			_, err := io.CopyN(io.Discard, r, int64(paddingLen))
			if err != nil {
				return nil, eof(err)
			}
		} else {
			// Data packet
			p := make([]byte, int(prefix))
			_, err := io.ReadFull(r, p)
			if err != nil {
				return nil, eof(err)
			}
			return p, nil
		}
	}
}

// recvLoop reads DNS queries, extracts payloads, and queues them to turbotunnel
func (l *DNSListener) recvLoop(ch chan<- *record) error {
	for {
		select {
		case <-l.closed:
			return nil
		default:
		}

		var buf [4096]byte
		n, addr, err := l.dnsConn.ReadFrom(buf[:])
		errors.LogInfo(l.ctx, "dnstt: server received ", n, " bytes from ", addr)
		if err != nil {
			select {
			case <-l.closed:
				return nil
			default:
				if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
					continue
				}
				return err
			}
		}

		// Parse the DNS query
		query, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			continue
		}

		// Process the query and extract payload
		resp, payload := responseFor(&query, l.domain)
		if resp == nil {
			// No response needed
			continue
		}

		// Extract ClientID from the payload
		var clientID turbotunnel.ClientID
		copied := copy(clientID[:], payload)
		payload = payload[copied:]
		errors.LogInfo(l.ctx, "dnstt: extracted ClientID, copied=", copied, " payload remaining=", len(payload), " first 16 bytes=", payload[:min(16, len(payload))])
		if copied == len(clientID) {
			// Discard padding and pull out the packets
			r := bytes.NewReader(payload)
			packetCount := 0
			for {
				p, err := nextPacket(r)
				if err != nil {
					errors.LogInfo(l.ctx, "dnstt: nextPacket returned error: ", err)
					break
				}
				packetCount++
				errors.LogInfo(l.ctx, "dnstt: queuing packet ", packetCount, " (", len(p), " bytes) for clientID=", clientID, " first 8 bytes=", p[:min(8, len(p))])
				l.ttConn.QueueIncoming(p, clientID)
				errors.LogInfo(l.ctx, "dnstt: packet queued successfully")
			}
			errors.LogInfo(l.ctx, "dnstt: queued ", packetCount, " packet(s) to ttConn")
		} else {
			// Payload too short for ClientID
			errors.LogWarning(l.ctx, "dnstt: payload too short for ClientID (", copied, " < ", len(clientID), ")")
			if resp != nil && resp.Rcode() == dns.RcodeNoError {
				resp.Flags |= dns.RcodeNameError
			}
		}

		// Send the record to sendLoop
		select {
		case ch <- &record{
			Resp:     resp,
			Addr:     addr,
			ClientID: clientID,
		}:
		case <-l.closed:
			return nil
		}
	}
}

// computeMaxEncodedPayload calculates the maximum payload size for DNS responses
func computeMaxEncodedPayload(mtu int) int {
	// Start with MTU
	limit := mtu
	// Subtract UDP header
	limit -= 8
	// Subtract IP header (IPv6 worst case)
	limit -= 40
	// Subtract DNS header
	limit -= 12
	// Subtract DNS question section (estimated)
	limit -= 256
	// Subtract DNS answer section overhead
	limit -= 64
	// Return with safety margin
	if limit < 512 {
		return 512
	}
	return limit
}

// sendLoop sends DNS responses with embedded downstream data
func (l *DNSListener) sendLoop(ch <-chan *record) error {
	maxEncodedPayload := computeMaxEncodedPayload(int(l.config.GetMTUOrDefault()))
	if maxEncodedPayload == 0 {
		maxEncodedPayload = computeMaxEncodedPayload(1200)
	}

	var nextRec *record
	for {
		rec := nextRec
		nextRec = nil

		if rec == nil {
			select {
			case r, ok := <-ch:
				if !ok {
					return nil
				}
				rec = r
			case <-l.closed:
				return nil
			}
		}

		if rec.Resp.Rcode() == dns.RcodeNoError && len(rec.Resp.Question) == 1 {
			// Fill the Answer section with downstream packets
			rec.Resp.Answer = []dns.RR{
				{
					Name:  rec.Resp.Question[0].Name,
					Type:  rec.Resp.Question[0].Type,
					Class: rec.Resp.Question[0].Class,
					TTL:   responseTTL,
					Data:  nil, // will be filled in below
				},
			}

			var payload bytes.Buffer
			limit := maxEncodedPayload
			timer := time.NewTimer(maxResponseDelay)
			unstash := l.ttConn.Unstash(rec.ClientID)
			outgoing := l.ttConn.OutgoingQueue(rec.ClientID)

			for {
				var p []byte
				select {
				case p = <-unstash:
				default:
					select {
					case p = <-unstash:
					case p = <-outgoing:
					default:
						select {
						case p = <-unstash:
						case p = <-outgoing:
						case <-timer.C:
						case nextRec = <-ch:
						case <-l.closed:
							return nil
						}
					}
				}
				timer.Reset(0)

				if len(p) == 0 {
					// Timer expired or new query
					break
				}

				limit -= 2 + len(p)
				if payload.Len() > 0 && limit < 0 {
					// Stash this packet for the next response
					l.ttConn.Stash(p, rec.ClientID)
					break
				}

				// Write length-prefixed packet
				errors.LogInfo(l.ctx, "dnstt: packing ", len(p), " bytes into DNS response")
				_ = binary.Write(&payload, binary.BigEndian, uint16(len(p)))
				_, _ = payload.Write(p)
			}
			timer.Stop()

			errors.LogInfo(l.ctx, "dnstt: assembled ", payload.Len(), " bytes payload for DNS response")

			rec.Resp.Answer[0].Data = dns.EncodeRDataTXT(payload.Bytes())
		}

		// Send the DNS response
		buf, err := rec.Resp.WireFormat()
		if err != nil {
			errors.LogWarning(l.ctx, "dnstt: failed to encode DNS response: ", err)
			continue
		}

		errors.LogInfo(l.ctx, "dnstt: sending ", len(buf), " bytes DNS response to ", rec.Addr)
		_, err = l.dnsConn.WriteTo(buf, rec.Addr)
		if err != nil {
			select {
			case <-l.closed:
				return nil
			default:
				if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
					continue
				}
				return err
			}
		}
	}
}

// acceptStreams accepts streams from a smux session and passes them to the handler
func (l *DNSListener) acceptStreams(conn *kcp.UDPSession) error {
	conv := conn.GetConv()
	errors.LogInfo(l.ctx, "dnstt: begin session ", conv)
	defer errors.LogInfo(l.ctx, "dnstt: end session ", conv)

	// Put a Noise channel on top of the KCP conn
	errors.LogInfo(l.ctx, "dnstt: session ", conv, " calling noise.NewServer...")
	rw, err := noise.NewServer(conn, l.privkey)
	if err != nil {
		errors.LogWarning(l.ctx, "dnstt: session ", conv, " noise.NewServer error: ", err)
		return err
	}
	errors.LogInfo(l.ctx, "dnstt: session ", conv, " noise.NewServer completed")

	// Optionally wrap with compression
	var smuxRW io.ReadWriteCloser = rw
	if l.config.Compression {
		compressedRW, err := turbotunnel.NewCompressedReadWriteCloser(rw)
		if err != nil {
			return err
		}
		smuxRW = compressedRW
	}

	// Put an smux session on top
	errors.LogInfo(l.ctx, "dnstt: session ", conv, " creating smux server...")
	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveTimeout = idleTimeout
	smuxConfig.MaxStreamBuffer = 4 * 1024 * 1024      // Match client: 4MB for higher throughput
	smuxConfig.MaxReceiveBuffer = 4 * 1024 * 1024     // Match client
	smuxConfig.MaxFrameSize = 32768                    // Match client: larger frames
	sess, err := smux.Server(smuxRW, smuxConfig)
	if err != nil {
		errors.LogWarning(l.ctx, "dnstt: session ", conv, " smux.Server error: ", err)
		return err
	}
	errors.LogInfo(l.ctx, "dnstt: session ", conv, " smux server created, accepting streams...")
	defer func() {
		_ = sess.Close()
	}()

	// Accept streams and pass to xray-core handler
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
				continue
			}
			return err
		}

		// Call handler with the stream connection
		// Note: Do NOT close the stream here - the handler is responsible for the connection lifetime
		// The handler spawns its own goroutines and returns immediately, similar to TCP transport
		go func(s *smux.Stream) {
			// Small delay to allow smux to send initial window update frame
			// This prevents deadlock when protocol handlers immediately read
			time.Sleep(50 * time.Millisecond)

			conn := NewConnection(s)
			l.handler(conn)
		}(stream)
	}
}

// acceptSessions accepts KCP sessions and passes them to acceptStreams
func (l *DNSListener) acceptSessions() error {
	errors.LogInfo(l.ctx, "dnstt: acceptSessions started, waiting for KCP connections...")
	for {
		select {
		case <-l.closed:
			return nil
		default:
		}

		errors.LogInfo(l.ctx, "dnstt: waiting for KCP connection...")
		errors.LogInfo(l.ctx, "dnstt: calling kcpListener.AcceptKCP()...")
		conn, err := l.kcpListener.AcceptKCP()
		errors.LogInfo(l.ctx, "dnstt: AcceptKCP returned, err=", err, " conn=", conn)
		if err != nil {
			select {
			case <-l.closed:
				return nil
			default:
				if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
					continue
				}
				return err
			}
		}

		// Configure KCP
		conn.SetStreamMode(true)
		conn.SetNoDelay(0, 0, 0, 1) // nc=1 => congestion window off
		conn.SetWindowSize(turbotunnel.QueueSize/2, turbotunnel.QueueSize/2)

		// Set KCP MTU - auto-calculated based on domain or from config
		mtu := int(l.config.GetMTUOrDefault())
		if !conn.SetMtu(mtu) {
			errors.LogWarning(l.ctx, "dnstt: failed to set KCP MTU to ", mtu)
		}

		// Handle streams in a goroutine
		go func() {
			err := l.acceptStreams(conn)
			if err != nil && err != io.ErrClosedPipe {
				errors.LogWarning(l.ctx, "dnstt: acceptStreams error: ", err)
			}
			_ = conn.Close()
		}()
	}
}

// Listen creates a new DNS tunnel listener (server-side)
func Listen(ctx context.Context, address xnet.Address, port xnet.Port,
	streamSettings *internet.MemoryStreamConfig,
	handler internet.ConnHandler) (internet.Listener, error) {

	config := streamSettings.ProtocolSettings.(*Config)

	// Validate server config
	if config.Domain == "" {
		return nil, errors.New("dnstt: domain required")
	}

	// Parse domain
	domain, err := dns.ParseName(config.Domain)
	if err != nil {
		return nil, errors.New("dnstt: invalid domain").Base(err)
	}

	// Load private key
	privkey, err := config.LoadPrivkey()
	if err != nil {
		return nil, errors.New("dnstt: failed to load privkey").Base(err)
	}

	// Create UDP listener on specified port
	udpAddr := &net.UDPAddr{
		IP:   address.IP(),
		Port: int(port),
	}
	dnsConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, errors.New("dnstt: failed to listen UDP").Base(err)
	}

	errors.LogInfo(ctx, "dnstt: listening on ", udpAddr, " for domain ", domain)

	// Create turbotunnel packet conn
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, idleTimeout*2)
	errors.LogInfo(ctx, "dnstt: created turbotunnel QueuePacketConn")

	// Create KCP listener
	errors.LogInfo(ctx, "dnstt: creating KCP listener with ServeConn...")
	kcpListener, err := kcp.ServeConn(nil, 0, 0, ttConn)
	if err != nil {
		_ = dnsConn.Close()
		return nil, errors.New("dnstt: failed to create KCP listener").Base(err)
	}

	// Create listener
	listener := &DNSListener{
		dnsConn:     dnsConn,
		ttConn:      ttConn,
		kcpListener: kcpListener,
		handler:     handler,
		config:      config,
		domain:      domain,
		privkey:     privkey,
		localAddr:   dnsConn.LocalAddr(),
		closed:      make(chan struct{}),
		ctx:         ctx,
	}

	// Start DNS query/response loops
	recordChan := make(chan *record, 4096)
	listener.wg.Add(3)

	errors.LogInfo(ctx, "dnstt: starting recvLoop...")
	go func() {
		defer listener.wg.Done()
		err := listener.recvLoop(recordChan)
		if err != nil {
			errors.LogWarning(ctx, "dnstt: recvLoop error: ", err)
		}
	}()

	errors.LogInfo(ctx, "dnstt: starting sendLoop...")
	go func() {
		defer listener.wg.Done()
		err := listener.sendLoop(recordChan)
		if err != nil {
			errors.LogWarning(ctx, "dnstt: sendLoop error: ", err)
		}
	}()

	errors.LogInfo(ctx, "dnstt: starting acceptSessions...")
	go func() {
		defer listener.wg.Done()
		err := listener.acceptSessions()
		if err != nil {
			errors.LogWarning(ctx, "dnstt: acceptSessions error: ", err)
		}
	}()

	errors.LogInfo(ctx, "dnstt: server started successfully")
	return listener, nil
}

func init() {
	common.Must(internet.RegisterTransportListener(protocolName, Listen))
}
