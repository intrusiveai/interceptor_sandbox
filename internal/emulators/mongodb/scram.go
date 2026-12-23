package mongodb

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"strconv"
	"strings"
)

// mechanism is one SCRAM variant as MongoDB defines it.
type mechanism struct {
	name       string
	hash       func() hash.Hash
	iterations int
	saltBytes  int
	// secret is what the mechanism feeds to PBKDF2 for an account.
	secret func(username, password string) string
}

// mechanisms lists the supported variants, strongest first, as hello
// advertises them.
//
// SCRAM-SHA-256 requires the password to be SASLprep-normalized. The emulator
// does not normalize, so a fixture password must be plain ASCII, which
// normalization leaves unchanged.
var mechanisms = []*mechanism{
	{name: "SCRAM-SHA-256", hash: sha256.New, iterations: 15000, saltBytes: 28,
		secret: func(_, password string) string { return password }},
	// MongoDB's SCRAM-SHA-1 hashes the password with the username first.
	{name: "SCRAM-SHA-1", hash: sha1.New, iterations: 10000, saltBytes: 16,
		secret: func(username, password string) string {
			digest := md5.Sum([]byte(username + ":mongo:" + password))
			return hex.EncodeToString(digest[:])
		}},
}

func (m *mechanism) mac(key []byte, message string) []byte {
	keyed := hmac.New(m.hash, key)
	keyed.Write([]byte(message))
	return keyed.Sum(nil)
}

// verifier is what the emulator keeps of an account for one mechanism: enough
// to check a proof, and not the password.
type verifier struct {
	mechanism *mechanism
	salt      []byte
	storedKey []byte
	serverKey []byte
}

func (m *mechanism) verifier(username, password string, salt []byte) (*verifier, error) {
	salted, err := pbkdf2.Key(m.hash, m.secret(username, password), salt, m.iterations, m.hash().Size())
	if err != nil {
		return nil, err
	}
	digest := m.hash()
	digest.Write(m.mac(salted, "Client Key"))
	return &verifier{mechanism: m, salt: salt, storedKey: digest.Sum(nil), serverKey: m.mac(salted, "Server Key")}, nil
}

// attributes splits a SCRAM message into its comma-separated fields.
func attributes(message string) map[byte]string {
	result := map[byte]string{}
	for _, attribute := range strings.Split(message, ",") {
		if len(attribute) >= 2 && attribute[1] == '=' {
			result[attribute[0]] = attribute[2:]
		}
	}
	return result
}

// clientFirst reads the message that opens a conversation. It accepts no
// channel binding and no authorization identity, as MongoDB does.
func clientFirst(message string) (username, binding, bare string, valid bool) {
	header, bare, found := strings.Cut(message, ",,")
	if !found || (header != "n" && header != "y") {
		return "", "", "", false
	}
	fields := attributes(bare)
	if _, extension := fields['m']; extension || fields['n'] == "" || fields['r'] == "" {
		return "", "", "", false
	}
	username = strings.NewReplacer("=2C", ",", "=3D", "=").Replace(fields['n'])
	return username, base64.StdEncoding.EncodeToString([]byte(header + ",,")), bare, true
}

// conversation is an exchange waiting for the client's proof.
type conversation struct {
	verifier *verifier
	// expected is the start of the only acceptable final message: the channel
	// binding and the combined nonce.
	expected string
	// transcript is the part of the signed text known so far.
	transcript string
	// skipEmpty is true when the client asked to end without the extra empty
	// round that otherwise follows an accepted proof.
	skipEmpty bool
	// proven is true once the proof has been accepted.
	proven bool
}

// challenge answers a client-first message with the salt, the iteration count
// and the combined nonce.
func (v *verifier) challenge(binding, bare, serverNonce string) (serverFirst string, pending *conversation) {
	nonce := attributes(bare)['r'] + serverNonce
	serverFirst = "r=" + nonce + ",s=" + base64.StdEncoding.EncodeToString(v.salt) + ",i=" + strconv.Itoa(v.mechanism.iterations)
	return serverFirst, &conversation{verifier: v, expected: "c=" + binding + ",r=" + nonce, transcript: bare + "," + serverFirst + ","}
}

// prove checks the client's proof and returns the server's signature.
func (c *conversation) prove(clientFinal string) (serverFinal string, accepted bool) {
	withoutProof, encoded, found := strings.Cut(clientFinal, ",p=")
	// Extensions may follow the nonce, so only the start is fixed.
	if !found || (withoutProof != c.expected && !strings.HasPrefix(withoutProof, c.expected+",")) {
		return "", false
	}
	proof, err := base64.StdEncoding.DecodeString(encoded)
	mechanism, signed := c.verifier.mechanism, c.transcript+withoutProof
	signature := mechanism.mac(c.verifier.storedKey, signed)
	if err != nil || len(proof) != len(signature) {
		return "", false
	}
	// The proof is the client key masked by the signature.
	for index := range proof {
		proof[index] ^= signature[index]
	}
	digest := mechanism.hash()
	digest.Write(proof)
	if !hmac.Equal(digest.Sum(nil), c.verifier.storedKey) {
		return "", false
	}
	return "v=" + base64.StdEncoding.EncodeToString(mechanism.mac(c.verifier.serverKey, signed)), true
}
