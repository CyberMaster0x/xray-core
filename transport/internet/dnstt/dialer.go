package dnstt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	dnstt_client "www.bamsoftware.com/git/dnstt.git/dnstt-client/lib"
	"www.bamsoftware.com/git/dnstt.git/dns"
)

var (
	// Global tunnel pool cache
	tunnelPoolCache = make(map[string]*dnstt_client.TunnelPool)
	tunnelPoolMutex sync.RWMutex
)

// poolKey generates a unique key for the tunnel pool cache
func poolKey(dnsServer, domain, pubkey string) string {
	h := sha256.New()
	h.Write([]byte(dnsServer))
	h.Write([]byte(domain))
	h.Write([]byte(pubkey))
	return hex.EncodeToString(h.Sum(nil))
}

// getOrCreateTunnelPool gets an existing tunnel pool or creates a new one
func getOrCreateTunnelPool(ctx context.Context, config *Config) (*dnstt_client.TunnelPool, error) {
	key := poolKey(config.DnsServer, config.Domain, config.Pubkey)

	// Try to get existing pool
	tunnelPoolMutex.RLock()
	pool, exists := tunnelPoolCache[key]
	tunnelPoolMutex.RUnlock()

	if exists && pool != nil && pool.Size() > 0 {
		return pool, nil
	}

	// Create new pool
	tunnelPoolMutex.Lock()
	defer tunnelPoolMutex.Unlock()

	// Double-check after acquiring write lock
	pool, exists = tunnelPoolCache[key]
	if exists && pool != nil && pool.Size() > 0 {
		return pool, nil
	}

	errors.LogInfo(ctx, "dnstt: creating new tunnel pool for ", config.Domain)

	// Parse domain
	domain, err := dns.ParseName(config.Domain)
	if err != nil {
		return nil, errors.New("dnstt: invalid domain").Base(err)
	}

	// Decode pubkey
	pubkeyBytes, err := hex.DecodeString(config.Pubkey)
	if err != nil {
		return nil, errors.New("dnstt: invalid pubkey hex").Base(err)
	}
	if len(pubkeyBytes) != 32 {
		return nil, errors.New("dnstt: pubkey must be 32 bytes")
	}

	// Get MTU - auto-calculated based on domain or from config
	mtu := int(config.GetMTUOrDefault())

	// Get uTLS fingerprint
	var utlsID *utls.ClientHelloID
	fingerprintStr := config.GetUTLSFingerprintOrDefault()
	if fingerprintStr != "none" && fingerprintStr != "" {
		// Parse uTLS fingerprint
		id, err := parseUTLSFingerprint(fingerprintStr)
		if err != nil {
			errors.LogWarning(ctx, "dnstt: invalid uTLS fingerprint, using none: ", err)
		} else {
			utlsID = id
		}
	}

	// Set global compression flag
	dnstt_client.UseCompression = config.Compression

	// Set global NumDNSSenders
	dnstt_client.NumDNSSenders = int(config.GetNumDNSSendersOrDefault())

	// Create tunnel pool
	pool = dnstt_client.NewTunnelPool()

	// Create N tunnels
	numTunnels := config.GetNumTunnelsOrDefault()
	errors.LogInfo(ctx, "dnstt: creating ", numTunnels, " tunnel(s)")

	for i := uint32(0); i < numTunnels; i++ {
		errors.LogInfo(ctx, "dnstt: creating tunnel ", i+1, "/", numTunnels, " (mtu=", mtu, " mode=", config.GetModeOrDefault(), " dns=", config.DnsServer, ")")
		errors.LogInfo(ctx, "dnstt: calling CreateTunnelExported...")
		tunnel, err := dnstt_client.CreateTunnelExported(
			utlsID,
			pubkeyBytes,
			domain,
			mtu,
			config.GetModeOrDefault(), // "udp"
			config.DnsServer,
		)
		if err != nil {
			errors.LogWarning(ctx, "dnstt: failed to create tunnel ", i+1, ": ", err)
			continue
		}
		errors.LogInfo(ctx, "dnstt: CreateTunnelExported returned successfully")
		pool.Add(tunnel)
		errors.LogInfo(ctx, "dnstt: tunnel ", i+1, "/", numTunnels, " created successfully")
	}

	if pool.Size() == 0 {
		return nil, errors.New("dnstt: failed to create any tunnels")
	}

	// Cache the pool
	tunnelPoolCache[key] = pool

	errors.LogInfo(ctx, "dnstt: tunnel pool created with ", pool.Size(), " tunnel(s)")
	return pool, nil
}

// parseUTLSFingerprint parses a uTLS fingerprint string
func parseUTLSFingerprint(fingerprint string) (*utls.ClientHelloID, error) {
	switch fingerprint {
	case "chrome":
		id := utls.HelloChrome_Auto
		return &id, nil
	case "firefox":
		id := utls.HelloFirefox_Auto
		return &id, nil
	case "safari":
		id := utls.HelloSafari_Auto
		return &id, nil
	case "ios":
		id := utls.HelloIOS_Auto
		return &id, nil
	case "android":
		id := utls.HelloAndroid_11_OkHttp
		return &id, nil
	case "edge":
		id := utls.HelloEdge_Auto
		return &id, nil
	case "360":
		id := utls.Hello360_Auto
		return &id, nil
	case "qq":
		id := utls.HelloQQ_Auto
		return &id, nil
	default:
		return nil, errors.New("unknown uTLS fingerprint: ", fingerprint)
	}
}

// Dial creates a new connection through the DNS tunnel
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "dnstt: dialing to ", dest)

	// Get config
	rawConfig := streamSettings.ProtocolSettings
	if rawConfig == nil {
		return nil, errors.New("dnstt: no config provided")
	}
	config, ok := rawConfig.(*Config)
	if !ok {
		return nil, errors.New("dnstt: invalid config type")
	}

	// Validate client config
	if err := config.Validate(); err != nil {
		return nil, errors.New("dnstt: invalid config").Base(err)
	}

	// Get or create tunnel pool
	pool, err := getOrCreateTunnelPool(ctx, config)
	if err != nil {
		return nil, errors.New("dnstt: failed to get tunnel pool").Base(err)
	}

	// Get a tunnel from the pool
	tunnel := pool.Get()
	if tunnel == nil {
		return nil, errors.New("dnstt: no tunnel available")
	}

	// Open a stream on the tunnel
	errors.LogInfo(ctx, "dnstt: calling OpenStream()...")
	stream, err := tunnel.OpenStream()
	if err != nil {
		return nil, errors.New("dnstt: failed to open stream").Base(err)
	}

	errors.LogInfo(ctx, "dnstt: stream opened successfully to ", dest)

	// Wrap in Connection
	conn := NewConnection(stream)

	return conn, nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
