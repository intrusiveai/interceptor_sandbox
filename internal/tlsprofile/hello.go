package tlsprofile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxHandshakeBytes bounds what is retained before a handshake completes.
	MaxHandshakeBytes = 16 << 10

	recordTypeAlert     = 21
	recordTypeHandshake = 22
	handshakeTypeHello  = 1

	extensionServerName          = 0
	extensionSupportedGroups     = 10
	extensionSignatureAlgorithms = 13
	extensionALPN                = 16
	extensionSupportedVersions   = 43
	extensionKeyShare            = 51
)

// errNotTLS reports that a peer sent something other than a TLS handshake
// record where a client hello was required.
var errNotTLS = errors.New("first bytes are not a TLS handshake record")

// clientHello holds the parts of a client hello that records report. Values
// are registry numbers; naming happens when a record is built.
type clientHello struct {
	legacyVersion    uint16
	legacyOffer      bool
	versions         []uint16
	cipherSuites     []uint16
	groups           []uint16
	keyShares        []uint16
	signatureSchemes []uint16
	alpn             []string
	serverName       string
}

// readClientHello reads TLS records from reader until one complete client hello
// handshake message is available. It returns every byte it consumed, so the
// caller can both retain them and replay them to the engine.
func readClientHello(reader io.Reader) ([]byte, []byte, error) {
	var raw, message []byte
	header := make([]byte, 5)
	for {
		if _, err := io.ReadFull(reader, header); err != nil {
			return raw, nil, err
		}
		raw = append(raw, header...)
		if header[0] != recordTypeHandshake || header[1] != 3 {
			return raw, nil, errNotTLS
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if length == 0 || len(raw)+length > MaxHandshakeBytes {
			return raw, nil, fmt.Errorf("client hello exceeds the %d-byte handshake limit", MaxHandshakeBytes)
		}
		fragment := make([]byte, length)
		if _, err := io.ReadFull(reader, fragment); err != nil {
			return raw, nil, err
		}
		raw = append(raw, fragment...)
		message = append(message, fragment...)
		if len(message) < 4 {
			continue
		}
		if message[0] != handshakeTypeHello {
			return raw, nil, errNotTLS
		}
		size := int(message[1])<<16 | int(message[2])<<8 | int(message[3])
		if size+4 > MaxHandshakeBytes {
			return raw, nil, fmt.Errorf("client hello exceeds the %d-byte handshake limit", MaxHandshakeBytes)
		}
		if len(message) >= size+4 {
			return raw, message[:size+4], nil
		}
	}
}

type cursor struct {
	data []byte
	bad  bool
}

func (c *cursor) take(count int) []byte {
	if c.bad || count < 0 || len(c.data) < count {
		c.bad = true
		return nil
	}
	value := c.data[:count]
	c.data = c.data[count:]
	return value
}

func (c *cursor) u8() int {
	if value := c.take(1); value != nil {
		return int(value[0])
	}
	return 0
}

func (c *cursor) u16() uint16 {
	if value := c.take(2); value != nil {
		return binary.BigEndian.Uint16(value)
	}
	return 0
}

func (c *cursor) vector8() *cursor  { return &cursor{data: c.take(c.u8()), bad: c.bad} }
func (c *cursor) vector16() *cursor { return &cursor{data: c.take(int(c.u16())), bad: c.bad} }

func (c *cursor) list16() []uint16 {
	var values []uint16
	for len(c.data) >= 2 && !c.bad {
		values = append(values, c.u16())
	}
	return values
}

// parseClientHello decodes one client hello handshake message, including its
// four-byte handshake header.
func parseClientHello(message []byte) (clientHello, error) {
	var hello clientHello
	if len(message) < 4 || message[0] != handshakeTypeHello {
		return hello, errors.New("not a client hello")
	}
	body := &cursor{data: message[4:]}
	hello.legacyVersion = body.u16()
	body.take(32)
	body.vector8()
	hello.cipherSuites = body.vector16().list16()
	body.vector8()
	if body.bad {
		return hello, errors.New("client hello is truncated")
	}
	if len(body.data) == 0 {
		hello.versions, hello.legacyOffer = []uint16{hello.legacyVersion}, true
		return hello, nil
	}
	extensions := body.vector16()
	if body.bad {
		return hello, errors.New("client hello extensions are truncated")
	}
	for len(extensions.data) > 0 {
		kind := extensions.u16()
		content := extensions.vector16()
		if extensions.bad || content.bad {
			return hello, errors.New("client hello extension is truncated")
		}
		switch kind {
		case extensionServerName:
			names := content.vector16()
			for len(names.data) > 0 && !names.bad {
				nameType := names.u8()
				name := names.vector16()
				if nameType == 0 && !name.bad {
					hello.serverName = string(name.data)
				}
			}
		case extensionSupportedGroups:
			hello.groups = content.vector16().list16()
		case extensionSignatureAlgorithms:
			hello.signatureSchemes = content.vector16().list16()
		case extensionALPN:
			protocols := content.vector16()
			for len(protocols.data) > 0 && !protocols.bad {
				hello.alpn = append(hello.alpn, string(protocols.vector8().data))
			}
		case extensionSupportedVersions:
			hello.versions = content.vector8().list16()
		case extensionKeyShare:
			shares := content.vector16()
			for len(shares.data) > 0 && !shares.bad {
				hello.keyShares = append(hello.keyShares, shares.u16())
				shares.vector16()
			}
		}
	}
	if len(hello.versions) == 0 {
		hello.versions, hello.legacyOffer = []uint16{hello.legacyVersion}, true
	}
	return hello, nil
}

// offersVersion reports whether the hello can be answered at version. A hello
// without the supported-versions extension offers its legacy version and
// everything below it.
func (h clientHello) offersVersion(version uint16) bool {
	if h.legacyOffer {
		return version <= h.legacyVersion
	}
	for _, offered := range h.versions {
		if offered == version {
			return true
		}
	}
	return false
}

func (h clientHello) offered() *Offered {
	offered := &Offered{ALPN: h.alpn, ServerName: h.serverName}
	for _, value := range h.versions {
		offered.Versions = append(offered.Versions, VersionLabel(value))
	}
	for _, value := range h.groups {
		offered.KeyExchanges = append(offered.KeyExchanges, KeyExchangeLabel(value))
	}
	for _, value := range h.keyShares {
		offered.KeyShares = append(offered.KeyShares, KeyExchangeLabel(value))
	}
	for _, value := range h.cipherSuites {
		offered.CipherSuites = append(offered.CipherSuites, CipherSuiteLabel(value))
	}
	for _, value := range h.signatureSchemes {
		offered.SignatureSchemes = append(offered.SignatureSchemes, SignatureSchemeLabel(value))
	}
	return offered
}
