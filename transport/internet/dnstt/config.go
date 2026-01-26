package dnstt

import (
	"encoding/hex"
	"os"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	// Client-side validation
	if c.DnsServer != "" || c.Pubkey != "" {
		if c.DnsServer == "" {
			return errors.New("dnstt: dns_server is required for client")
		}
		if c.Domain == "" {
			return errors.New("dnstt: domain is required")
		}
		if c.Pubkey == "" {
			return errors.New("dnstt: pubkey is required for client")
		}

		// Validate pubkey format (should be 64 hex chars = 32 bytes)
		pubkeyBytes, err := hex.DecodeString(c.Pubkey)
		if err != nil {
			return errors.New("dnstt: invalid pubkey hex encoding").Base(err)
		}
		if len(pubkeyBytes) != 32 {
			return errors.New("dnstt: pubkey must be 32 bytes (64 hex chars)")
		}
	}

	// Server-side validation
	if c.Privkey != "" || c.PrivkeyFile != "" {
		if c.Domain == "" {
			return errors.New("dnstt: domain is required")
		}
		if c.Privkey == "" && c.PrivkeyFile == "" {
			return errors.New("dnstt: privkey or privkey_file is required for server")
		}

		// Validate privkey if provided directly
		if c.Privkey != "" {
			privkeyBytes, err := hex.DecodeString(c.Privkey)
			if err != nil {
				return errors.New("dnstt: invalid privkey hex encoding").Base(err)
			}
			if len(privkeyBytes) != 32 {
				return errors.New("dnstt: privkey must be 32 bytes (64 hex chars)")
			}
		}
	}

	// Validate MTU if specified
	// MTU of 0 means auto-calculate based on domain name
	if c.Mtu > 0 && c.Mtu < 50 {
		return errors.New("dnstt: mtu must be at least 50 bytes or 0 for auto-calculate")
	}
	if c.Mtu > 0 {
		// Calculate max safe MTU for this domain
		maxSafeMTU := CalculateOptimalMTU(c.Domain)
		if int(c.Mtu) > maxSafeMTU*2 {
			return errors.New("dnstt: mtu too large for domain, will cause DNS name length errors (max safe: ", maxSafeMTU, ")")
		}
	}

	// Validate tunnel count
	if c.NumTunnels > 10 {
		return errors.New("dnstt: num_tunnels should not exceed 10")
	}

	// Validate DNS sender count
	if c.NumDnsSenders > 10 {
		return errors.New("dnstt: num_dns_senders should not exceed 10")
	}

	return nil
}

// GetModeOrDefault returns the transport mode (default: "udp")
func (c *Config) GetModeOrDefault() string {
	if c.Mode == "" {
		return "udp"
	}
	return c.Mode
}

// GetNumTunnelsOrDefault returns the number of parallel tunnels (default: 1)
func (c *Config) GetNumTunnelsOrDefault() uint32 {
	if c.NumTunnels == 0 {
		return 1
	}
	return c.NumTunnels
}

// GetNumDNSSendersOrDefault returns the number of parallel DNS senders (default: 1)
func (c *Config) GetNumDNSSendersOrDefault() uint32 {
	if c.NumDnsSenders == 0 {
		return 1
	}
	return c.NumDnsSenders
}

// CalculateOptimalMTU calculates the optimal MTU based on domain name length
// DNS names are limited to 253 octets total
// Formula accounts for base32 encoding expansion and label chunking
func CalculateOptimalMTU(domain string) int {
	const (
		maxDNSName     = 253 // Maximum DNS name length in octets
		clientIDLen    = 8   // ClientID length
		paddingPrefix  = 1   // Padding length prefix byte
		paddingLen     = 3   // Padding bytes (numPadding constant)
		dataPrefix     = 1   // Data length prefix byte
		base32Overhead = 8   // Base32 encoding: 5 bytes -> 8 bytes
		base32Input    = 5
		labelSize      = 63  // DNS labels are max 63 octets
	)

	// Calculate domain length (including dots)
	domainLen := len(domain)

	// Available space for base32 encoded data
	// Format: <base32-labels>.<domain>
	// We need 1 dot separator between encoded data and domain
	maxEncodedLen := maxDNSName - domainLen - 1

	// Account for label chunking overhead
	// When base32 data is split into 63-byte labels, we add dots between them
	// Formula: X bytes encoded -> ceil(X/63) labels -> adds (ceil(X/63) - 1) dots
	// Total: X + ceil(X/63) - 1 <= maxEncodedLen
	// Approximate: X * (1 + 1/63) <= maxEncodedLen + 1
	// X <= (maxEncodedLen + 1) * 63/64
	maxBase32Len := ((maxEncodedLen + 1) * labelSize) / (labelSize + 1)

	// Add safety margin for label boundary edge cases
	maxBase32Len -= 10

	// Decode base32 length to get decoded byte length
	// base32: 8 encoded bytes = 5 decoded bytes
	maxDecodedLen := (maxBase32Len * base32Input) / base32Overhead

	// Subtract protocol overhead to get max payload
	overhead := clientIDLen + paddingPrefix + paddingLen + dataPrefix
	maxPayload := maxDecodedLen - overhead

	// KCP adds its own header (typically ~24 bytes)
	// MTU should be less than maxPayload to account for KCP framing
	mtu := maxPayload - 24

	// Ensure reasonable bounds
	if mtu < 50 {
		mtu = 50
	}
	if mtu > 500 {
		mtu = 500
	}

	return mtu
}

// GetMTUOrDefault returns the MTU value, auto-calculating if not specified
func (c *Config) GetMTUOrDefault() uint32 {
	if c.Mtu == 0 {
		// Auto-calculate based on domain
		if c.Domain != "" {
			return uint32(CalculateOptimalMTU(c.Domain))
		}
		// Fallback to conservative default
		return 120
	}
	return c.Mtu
}

// GetUTLSFingerprintOrDefault returns the uTLS fingerprint (default: "none")
func (c *Config) GetUTLSFingerprintOrDefault() string {
	if c.UtlsFingerprint == "" {
		return "none"
	}
	return c.UtlsFingerprint
}

// LoadPrivkey loads the private key from the config
// Returns the 32-byte private key
func (c *Config) LoadPrivkey() ([]byte, error) {
	// Try direct privkey first
	if c.Privkey != "" {
		privkeyBytes, err := hex.DecodeString(c.Privkey)
		if err != nil {
			return nil, errors.New("dnstt: invalid privkey hex encoding").Base(err)
		}
		if len(privkeyBytes) != 32 {
			return nil, errors.New("dnstt: privkey must be 32 bytes (64 hex chars)")
		}
		return privkeyBytes, nil
	}

	// Try loading from file
	if c.PrivkeyFile != "" {
		data, err := os.ReadFile(c.PrivkeyFile)
		if err != nil {
			return nil, errors.New("dnstt: failed to read privkey file").Base(err)
		}

		// Remove whitespace and newlines
		hexStr := string(data)
		hexStr = trimWhitespace(hexStr)

		privkeyBytes, err := hex.DecodeString(hexStr)
		if err != nil {
			return nil, errors.New("dnstt: invalid privkey hex in file").Base(err)
		}
		if len(privkeyBytes) != 32 {
			return nil, errors.New("dnstt: privkey in file must be 32 bytes (64 hex chars)")
		}
		return privkeyBytes, nil
	}

	return nil, errors.New("dnstt: no privkey or privkey_file specified")
}

// trimWhitespace removes whitespace and newlines from a string
func trimWhitespace(s string) string {
	result := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			result = append(result, c)
		}
	}
	return string(result)
}

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(protocolName, func() interface{} {
		return new(Config)
	}))
}
