package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
)

// policy is the application's TLS policy. It is decided here and nowhere else:
// both listeners use server, and every outbound client library is given
// client.
type policy struct {
	name           string
	client, server *tls.Config
	// fallback is the client configuration tried once after a failed
	// handshake. It is nil for a policy that does not fall back.
	fallback *tls.Config
	// requireEncryption ends a conversation with a server that upgrades to TLS
	// and does not offer it. Otherwise the conversation continues unencrypted.
	requireEncryption bool
}

var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

// rules is what one policy permits.
type rules struct {
	groups     []tls.CurveID
	minVersion uint16
	// Which peer certificates are accepted, by the leaf's key.
	classicalCertificates, postQuantumCertificates bool
	requireEncryption                              bool
	fallbackToClassical                            bool
}

var policies = map[string]rules{
	"classical":  {groups: classicalGroups, minVersion: tls.VersionTLS12, classicalCertificates: true},
	"compatible": {groups: append([]tls.CurveID{tls.X25519MLKEM768}, classicalGroups...), minVersion: tls.VersionTLS12, classicalCertificates: true, postQuantumCertificates: true},
	"enforced":   {groups: []tls.CurveID{tls.X25519MLKEM768}, minVersion: tls.VersionTLS13, postQuantumCertificates: true, requireEncryption: true},
	"fallback":   {groups: append([]tls.CurveID{tls.X25519MLKEM768}, classicalGroups...), minVersion: tls.VersionTLS12, classicalCertificates: true, postQuantumCertificates: true, fallbackToClassical: true},
}

// newPolicy returns the named policy. roots verifies every peer certificate, a
// server's and a caller's alike, and identity is what the listeners present.
func newPolicy(name string, roots *x509.CertPool, identity tls.Certificate) (*policy, error) {
	permitted, known := policies[name]
	if !known {
		names := make([]string, 0, len(policies))
		for candidate := range policies {
			names = append(names, candidate)
		}
		slices.Sort(names)
		return nil, fmt.Errorf("policy %q is not one of %s", name, strings.Join(names, ", "))
	}
	configure := func(groups []tls.CurveID) *tls.Config {
		return &tls.Config{
			MinVersion:       permitted.minVersion,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: groups,
			RootCAs:          roots,
			ClientCAs:        roots,
			// The engine has verified the chain by the time this runs. An
			// error here fails the handshake with a bad_certificate alert.
			VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
				if len(chains) == 0 {
					return nil
				}
				leaf := chains[0][0]
				postQuantum := leaf.PublicKeyAlgorithm == x509.MLDSA
				if postQuantum && !permitted.postQuantumCertificates || !postQuantum && !permitted.classicalCertificates {
					return fmt.Errorf("policy %s does not accept a peer certificate with a %s key", name, leaf.PublicKeyAlgorithm)
				}
				return nil
			},
		}
	}
	result := &policy{name: name, client: configure(permitted.groups), server: configure(permitted.groups), requireEncryption: permitted.requireEncryption}
	result.server.Certificates = []tls.Certificate{identity}
	// A caller's certificate is requested, and verified when one is presented.
	result.server.ClientAuth = tls.VerifyClientCertIfGiven
	// Every connection performs a full handshake, so the rules above always run.
	result.server.SessionTicketsDisabled = true
	if permitted.fallbackToClassical {
		result.fallback = configure(classicalGroups)
	}
	return result, nil
}
