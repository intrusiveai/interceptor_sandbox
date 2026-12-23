package mysql

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
)

const (
	cachingSHA2    = "caching_sha2_password"
	nativePassword = "mysql_native_password"
	scrambleSize   = 20

	// What caching_sha2_password exchanges after the client's scramble.
	fastAuthSuccess  = 0x03
	performFullAuth  = 0x04
	requestPublicKey = 0x02
)

// greet sends the unencrypted server greeting. It advertises TLS unless the
// service's level withholds encryption.
func (s *session) greet() error {
	s.capabilities = serverCapabilities
	if s.conn.Offered() {
		s.capabilities |= clientSSL
	}
	packet := append([]byte{10}, s.version...)
	packet = binary.LittleEndian.AppendUint32(append(packet, 0), s.id)
	packet = append(append(packet, s.scramble[:8]...), 0)
	packet = binary.LittleEndian.AppendUint16(packet, uint16(s.capabilities))
	packet = binary.LittleEndian.AppendUint16(append(packet, collationID), statusAutocommit)
	packet = binary.LittleEndian.AppendUint16(packet, uint16(s.capabilities>>16))
	packet = append(packet, scrambleSize+1)
	packet = append(packet, make([]byte, 10)...)
	packet = append(append(packet, s.scramble[8:]...), 0)
	return s.send(append(append(packet, cachingSHA2...), 0))
}

type handshakeResponse struct {
	username string
	proof    []byte
	database string
	plugin   string
}

// clientFlags are the capability flags that start a handshake response.
func clientFlags(payload []byte) uint32 {
	if len(payload) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(payload)
}

// parseHandshakeResponse reads a protocol 4.1 handshake response, keeping only
// the capabilities the greeting offered.
func (s *session) parseHandshakeResponse(payload []byte) (handshakeResponse, error) {
	if clientFlags(payload)&clientProtocol41 == 0 {
		return handshakeResponse{}, fmt.Errorf("the %d-byte handshake response does not use protocol 4.1", len(payload))
	}
	s.capabilities &= clientFlags(payload)
	packet := fields{rest: payload}
	packet.take("capability flags, maximum packet size, character set and filler", sslRequestSize)
	response := handshakeResponse{username: packet.terminated("user name")}
	switch {
	case s.capabilities&clientPluginAuthLenenc != 0:
		response.proof = packet.take("authentication response", packet.length("authentication response length"))
	case s.capabilities&clientSecureConnection != 0:
		if length := packet.take("authentication response length", 1); length != nil {
			response.proof = packet.take("authentication response", int(length[0]))
		}
	default:
		response.proof = []byte(packet.terminated("authentication response"))
	}
	if s.capabilities&clientConnectWithDB != 0 {
		response.database = packet.terminated("database")
	}
	// A client that cannot name a plugin can only have used this one.
	response.plugin = nativePassword
	if s.capabilities&clientPluginAuth != 0 {
		response.plugin = packet.terminated("authentication plugin")
	}
	if s.capabilities&clientConnectAttrs != 0 {
		// Connection attributes describe the client and are not used.
		packet.take("connection attributes", packet.length("connection attributes length"))
	}
	return response, packet.err
}

// login runs the connection phase: the optional upgrade to TLS, the handshake
// response and authentication. It reports whether the client is logged in.
func (s *session) login(ctx context.Context) (bool, error) {
	payload, err := s.read()
	if err != nil {
		return false, err
	}
	if len(payload) == sslRequestSize && clientFlags(payload)&clientSSL != 0 {
		if !s.conn.Offered() {
			// The greeting did not advertise TLS, as on a server without it.
			return false, s.send(errorPacket(errHandshake, stateCommunication, "Bad handshake: the server did not offer TLS"))
		}
		if err := s.conn.Upgrade(ctx); err != nil {
			return false, err
		}
		if payload, err = s.read(); err != nil {
			return false, err
		}
	} else {
		proceed, err := s.conn.ProceedUnencrypted(ctx)
		if err != nil {
			return false, err
		}
		if !proceed {
			return false, s.send(errorPacket(errSecureTransport, stateGeneral, "Connections using insecure transport are prohibited while --require_secure_transport=ON."))
		}
	}
	response, err := s.parseHandshakeResponse(payload)
	if err != nil {
		return false, s.send(errorPacket(errHandshake, stateCommunication, "Bad handshake: %v", err))
	}
	plugin, authenticated, err := s.authenticate(response)
	if err != nil {
		return false, err
	}
	account := s.accounts[response.username]
	accepted := authenticated && (response.database == "" || response.database == account.database)
	detail := map[string]any{"username": recorded(response.username), "auth_plugin": plugin, "accepted": accepted}
	if response.database != "" {
		detail["database"] = recorded(response.database)
	}
	reply := okPacket(headerOK, 0)
	switch {
	case !authenticated:
		using := "YES"
		if len(response.proof) == 0 {
			using = "NO"
		}
		detail["error"] = errAccessDenied
		reply = errorPacket(errAccessDenied, stateAccessDenied, "Access denied for user '%s'@'localhost' (using password: %s)", response.username, using)
	case !accepted:
		detail["error"] = errDatabaseDenied
		reply = databaseDenied(response.username, response.database)
	default:
		s.username, s.granted, s.database = response.username, account.database, response.database
	}
	return accepted, s.runtime.Command(ctx, "login", detail, func(context.Context) error { return s.send(reply) })
}

// authenticate verifies the client's proof of the account's password with the
// plugin the client chose, switching it to caching_sha2_password when it chose
// one the emulator cannot verify. It returns the plugin that decided.
func (s *session) authenticate(response handshakeResponse) (string, bool, error) {
	account, known := s.accounts[response.username]
	plugin, proof := response.plugin, response.proof
	if plugin != cachingSHA2 && plugin != nativePassword {
		plugin = cachingSHA2
		request := append(append([]byte{headerEOF}, plugin...), 0)
		if err := s.send(append(append(request, s.scramble...), 0)); err != nil {
			return plugin, false, err
		}
		var err error
		if proof, err = s.read(); err != nil {
			return plugin, false, err
		}
	}
	if plugin == nativePassword {
		return plugin, known && hmac.Equal(proof, nativeProof(account.password, s.scramble)), nil
	}
	if known && hmac.Equal(proof, cachingSHA2Proof(account.password, s.scramble)) {
		if account.password == "" {
			return plugin, true, nil
		}
		return plugin, true, s.send([]byte{headerMoreData, fastAuthSuccess})
	}
	// Full authentication sends the password itself, so it is only possible
	// over TLS: the emulator holds no RSA key to protect it otherwise. A client
	// that sent no scramble, or asked for that key, is told to use it.
	if !s.conn.Encrypted() || len(proof) != 0 && !bytes.Equal(proof, []byte{requestPublicKey}) {
		return plugin, false, nil
	}
	if err := s.send([]byte{headerMoreData, performFullAuth}); err != nil {
		return plugin, false, err
	}
	password, err := s.read()
	if err != nil {
		return plugin, false, err
	}
	if len(password) == 0 || password[len(password)-1] != 0 {
		// Not a NUL-terminated password: for one, a request for the RSA key.
		return plugin, false, nil
	}
	return plugin, known && subtle.ConstantTimeCompare(password[:len(password)-1], []byte(account.password)) == 1, nil
}

// nativeProof is SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password))).
func nativeProof(password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	first := sha1.Sum([]byte(password))
	second := sha1.Sum(first[:])
	mask := sha1.Sum(append(bytes.Clone(scramble), second[:]...))
	subtle.XORBytes(first[:], first[:], mask[:])
	return first[:]
}

// cachingSHA2Proof is SHA256(password) XOR SHA256(SHA256(SHA256(password)) + scramble).
func cachingSHA2Proof(password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	first := sha256.Sum256([]byte(password))
	second := sha256.Sum256(first[:])
	mask := sha256.Sum256(append(second[:], scramble...))
	subtle.XORBytes(first[:], first[:], mask[:])
	return first[:]
}
