package dnstt

import (
	"net"
)

// Connection is a wrapper for dnstt stream connections
// It wraps the smux.Stream to provide proper RemoteAddr/LocalAddr for Xray-core
type Connection struct {
	net.Conn
	prefixBuf []byte // Buffer for replaying data that was read during testing
	prefixPos int    // Current position in the prefix buffer
}

// NewConnection creates a new Connection wrapper
func NewConnection(conn net.Conn) *Connection {
	return &Connection{
		Conn:      conn,
		prefixBuf: nil,
		prefixPos: 0,
	}
}

// NewConnectionWithPrefix creates a Connection that will replay the given data on subsequent reads
func NewConnectionWithPrefix(conn net.Conn, prefix []byte) *Connection {
	return &Connection{
		Conn:      conn,
		prefixBuf: prefix,
		prefixPos: 0,
	}
}

// Read implements net.Conn.Read, replaying the prefix buffer first if it was set
func (c *Connection) Read(b []byte) (int, error) {
	// If we have prefix data to replay, return it first
	if c.prefixBuf != nil && c.prefixPos < len(c.prefixBuf) {
		n := copy(b, c.prefixBuf[c.prefixPos:])
		c.prefixPos += n
		if c.prefixPos >= len(c.prefixBuf) {
			// We've consumed all the prefix, clear it
			c.prefixBuf = nil
		}
		return n, nil
	}

	// Otherwise, read from the underlying connection
	return c.Conn.Read(b)
}

// Write implements net.Conn.Write
func (c *Connection) Write(b []byte) (n int, err error) {
	return c.Conn.Write(b)
}

// RemoteAddr returns the underlying connection's remote address if available,
// otherwise returns a fake TCP address for compatibility with Xray-core
func (c *Connection) RemoteAddr() net.Addr {
	if c.Conn != nil {
		if addr := c.Conn.RemoteAddr(); addr != nil {
			return addr
		}
	}
	// Fallback to fake address for smux streams which don't have real addresses
	return &net.TCPAddr{
		IP:   net.IPv4(192, 0, 2, 1),
		Port: 1,
	}
}

// LocalAddr returns the underlying connection's local address if available,
// otherwise returns a fake TCP address for compatibility with Xray-core
func (c *Connection) LocalAddr() net.Addr {
	if c.Conn != nil {
		if addr := c.Conn.LocalAddr(); addr != nil {
			return addr
		}
	}
	// Fallback to fake address
	return &net.TCPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: 19999,
	}
}
