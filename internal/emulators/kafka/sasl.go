package kafka

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"hash"
	"strings"
)

const (
	mechanismPlain = "PLAIN"
	// A broker's default and minimum SCRAM iteration count.
	scramIterations = 4096
)

// The messages a broker gives for a failed login.
const (
	plainFailure = "Authentication failed: Invalid username or password"
	scramFailure = "Authentication failed during authentication due to invalid credentials with SASL mechanism %s"
)

var scramHashes = map[string]func() hash.Hash{"SCRAM-SHA-256": sha256.New, "SCRAM-SHA-512": sha512.New}

// mechanisms lists what SaslHandshake offers.
var mechanisms = []string{mechanismPlain, "SCRAM-SHA-256", "SCRAM-SHA-512"}

// scramCredential is what a SCRAM server keeps instead of a password (RFC 5802).
type scramCredential struct {
	salt, storedKey, serverKey []byte
}

// account is one fixture account.
type account struct {
	password string
	scram    map[string]scramCredential
}

func sign(algorithm func() hash.Hash, key []byte, message string) []byte {
	mac := hmac.New(algorithm, key)
	mac.Write([]byte(message))
	return mac.Sum(nil)
}

// newAccount derives an account's SCRAM credentials with a salt that is random
// for every session.
func newAccount(password string) (*account, error) {
	result := &account{password: password, scram: map[string]scramCredential{}}
	for mechanism, algorithm := range scramHashes {
		salt := make([]byte, 16)
		rand.Read(salt)
		salted, err := pbkdf2.Key(algorithm, password, salt, scramIterations, algorithm().Size())
		if err != nil {
			return nil, fmt.Errorf("derive the %s credential: %w", mechanism, err)
		}
		digest := algorithm()
		digest.Write(sign(algorithm, salted, "Client Key"))
		result.scram[mechanism] = scramCredential{salt: salt, storedKey: digest.Sum(nil), serverKey: sign(algorithm, salted, "Server Key")}
	}
	return result, nil
}

// scramExchange is a SCRAM login between its two client messages.
type scramExchange struct {
	username   string
	credential scramCredential
	// header is the channel-binding header the client's first message began with.
	header string
	nonce  string
	// transcript is the part of the signed message known after the first step.
	transcript string
}

// saslStep is the outcome of one message from the client's SASL mechanism.
type saslStep struct {
	detail map[string]any
	// token is the mechanism's answer.
	token []byte
	// failure is the broker's message when the login failed.
	failure string
	// gap says why a login is outside coverage, when it is.
	gap string
	// commit applies a successful step to the session.
	commit func()
}

// authenticate runs one step of the chosen mechanism. It changes nothing: the
// caller commits a successful step under the activity exclusion.
func (s *session) authenticate(token []byte) saslStep {
	if s.mechanism == mechanismPlain {
		return s.plain(token)
	}
	if s.scram == nil {
		return s.scramFirst(token)
	}
	return s.scramFinal(token)
}

func (s *session) loggedIn() {
	s.authenticated, s.legacy, s.mechanism, s.scram = true, false, "", nil
}

// plain checks a PLAIN message: an optional authorization identity, the
// username and the password, separated by zero bytes (RFC 4616).
func (s *session) plain(token []byte) saslStep {
	step := saslStep{detail: map[string]any{"mechanism": mechanismPlain, "authenticated": false}, failure: plainFailure}
	parts := bytes.Split(token, []byte{0})
	if len(parts) != 3 {
		return step
	}
	username := string(parts[1])
	step.detail["username"] = username
	known := s.broker.accounts[username]
	if known == nil || (len(parts[0]) != 0 && string(parts[0]) != username) || subtle.ConstantTimeCompare(parts[2], []byte(known.password)) != 1 {
		return step
	}
	step.detail["authenticated"], step.failure, step.commit = true, "", s.loggedIn
	return step
}

// scramName decodes a username as SCRAM carries it: "=2C" is a comma and "=3D"
// an equals sign.
func scramName(encoded string) (string, bool) {
	decoded := strings.ReplaceAll(strings.ReplaceAll(encoded, "=2C", ","), "=3D", "=")
	return decoded, strings.Count(decoded, "=") == strings.Count(encoded, "=3D")
}

// scramFirst answers the client's first message, "n,,n=<user>,r=<nonce>", with
// the salt, the iteration count and the nonce extended by the server.
func (s *session) scramFirst(token []byte) saslStep {
	mechanism := s.mechanism
	step := saslStep{detail: map[string]any{"mechanism": mechanism, "step": "client-first", "authenticated": false}, failure: fmt.Sprintf(scramFailure, mechanism)}
	// The header is the channel-binding flag and an optional authorization
	// identity, each followed by a comma.
	parts := strings.SplitN(string(token), ",", 3)
	if len(parts) != 3 {
		return step
	}
	if strings.HasPrefix(parts[0], "p=") {
		step.gap = "SCRAM channel binding is outside coverage"
		return step
	}
	fields := strings.Split(parts[2], ",")
	if (parts[0] != "n" && parts[0] != "y") || len(fields) < 2 || !strings.HasPrefix(fields[0], "n=") || !strings.HasPrefix(fields[1], "r=") || len(fields[1]) == 2 {
		return step
	}
	username, valid := scramName(fields[0][2:])
	if !valid {
		return step
	}
	step.detail["username"] = username
	if len(fields) > 2 {
		step.gap = "SCRAM extensions (delegation tokens) are outside coverage"
		return step
	}
	known := s.broker.accounts[username]
	if known == nil || (parts[1] != "" && parts[1] != "a="+fields[0][2:]) {
		return step
	}
	credential := known.scram[mechanism]
	nonce := fields[1][2:] + rand.Text()
	first := fmt.Sprintf("r=%s,s=%s,i=%d", nonce, base64.StdEncoding.EncodeToString(credential.salt), scramIterations)
	exchange := &scramExchange{username: username, credential: credential, header: parts[0] + "," + parts[1] + ",", nonce: nonce, transcript: parts[2] + "," + first}
	delete(step.detail, "authenticated")
	step.token, step.failure, step.commit = []byte(first), "", func() { s.scram = exchange }
	return step
}

// scramFinal checks the client's proof, "c=<header>,r=<nonce>,p=<proof>", and
// answers with the server's signature.
func (s *session) scramFinal(token []byte) saslStep {
	mechanism, exchange, algorithm := s.mechanism, s.scram, scramHashes[s.mechanism]
	step := saslStep{detail: map[string]any{"mechanism": mechanism, "step": "client-final", "username": exchange.username, "authenticated": false}, failure: fmt.Sprintf(scramFailure, mechanism)}
	message := string(token)
	split := strings.LastIndex(message, ",p=")
	if split < 0 {
		return step
	}
	unproven := message[:split]
	proof, err := base64.StdEncoding.DecodeString(message[split+3:])
	if err != nil || unproven != "c="+base64.StdEncoding.EncodeToString([]byte(exchange.header))+",r="+exchange.nonce {
		return step
	}
	signed := exchange.transcript + "," + unproven
	// The proof is the client key masked by a signature only the holder of the
	// stored key can make; unmasking it must give back the key that was stored.
	clientKey := sign(algorithm, exchange.credential.storedKey, signed)
	if len(proof) != len(clientKey) {
		return step
	}
	subtle.XORBytes(clientKey, clientKey, proof)
	digest := algorithm()
	digest.Write(clientKey)
	if !hmac.Equal(digest.Sum(nil), exchange.credential.storedKey) {
		return step
	}
	final := "v=" + base64.StdEncoding.EncodeToString(sign(algorithm, exchange.credential.serverKey, signed))
	step.detail["authenticated"] = true
	step.token, step.failure, step.commit = []byte(final), "", s.loggedIn
	return step
}

// saslHandshake lets the client choose its mechanism. Version 0 also means the
// client sends its SASL bytes with no request around them.
func (s *session) saslHandshake(_ context.Context, version int16, r *reader) *reply {
	mechanism := r.string()
	answer := &reply{detail: map[string]any{"mechanism": mechanism}}
	code, offered := errNone, mechanisms
	_, scram := scramHashes[mechanism]
	switch {
	case s.broker.security == securitySSL:
		code, offered, answer.gap = errIllegalSaslState, nil, "a SASL login on a service whose options.security is "+securitySSL
	case s.authenticated:
		code, offered, answer.gap = errIllegalSaslState, nil, "a second SASL login on an authenticated connection"
	case mechanism != mechanismPlain && !scram:
		code, answer.gap, answer.close = errUnsupportedSaslMechanism, fmt.Sprintf("SASL mechanism %q is not offered", mechanism), true
	}
	answer.respond = func(w *writer) {
		if code == errNone {
			s.mechanism, s.scram, s.legacy = mechanism, nil, version == 0
		}
		w.int16(code)
		w.array(len(offered))
		for _, name := range offered {
			w.string(name)
		}
	}
	return answer
}

func (s *session) saslAuthenticate(_ context.Context, version int16, r *reader) *reply {
	token := r.bytes()
	r.tags()
	answer := &reply{}
	if r.err != nil {
		return answer
	}
	var step saslStep
	code := errIllegalSaslState
	switch {
	case s.broker.security == securitySSL:
		step.failure, answer.gap = "SaslAuthenticate request received on a listener without SASL", "a SASL login on a service whose options.security is "+securitySSL
	case s.authenticated:
		step.failure, answer.gap = "SaslAuthenticate request received after successful authentication", "a second SASL login on an authenticated connection"
	case s.mechanism == "":
		step.failure, answer.close = "SaslAuthenticate request received before a SaslHandshake request", true
	default:
		step = s.authenticate(token)
		code, answer.gap, answer.close = errSaslAuthenticationFailed, step.gap, step.failure != ""
	}
	answer.detail = step.detail
	answer.respond = func(w *writer) {
		var message *string
		if step.failure == "" {
			code = errNone
			step.commit()
		} else {
			message = &step.failure
		}
		w.int16(code)
		w.nullableString(message)
		w.bytes(step.token)
		if version >= 1 {
			w.int64(0) // session lifetime: the login never expires
		}
		w.tags()
	}
	return answer
}

// legacyToken handles SASL bytes that arrive framed by size alone, after a
// version 0 handshake. A failed login gets no answer: the connection ends.
func (s *session) legacyToken(ctx context.Context, token []byte) error {
	runtime := s.broker.runtime
	step := s.authenticate(token)
	step.detail["framing"] = "sasl_handshake_v0"
	err := runtime.Command(ctx, "sasl_authenticate", step.detail, func(context.Context) error {
		if step.failure != "" {
			return nil
		}
		step.commit()
		return s.writeFrame(step.token)
	})
	if err == nil && step.gap != "" {
		err = runtime.Unsupported(ctx, "sasl_authenticate", step.gap)
	}
	if err == nil && step.failure != "" {
		err = errConnectionEnded
	}
	return err
}
