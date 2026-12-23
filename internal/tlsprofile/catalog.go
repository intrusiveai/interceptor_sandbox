// Package tlsprofile is the one shared TLS layer for every connection that
// Interceptor terminates for the application or opens to it. It owns the
// algorithm catalog, encryption levels, certificates, the handshake and the
// handshake record. It contains nothing protocol-specific and draws no
// conclusion from what it observes.
package tlsprofile

import (
	"crypto/tls"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
)

const (
	ClassPQHybrid  = "pq_hybrid"
	ClassPQ        = "pq"
	ClassClassical = "classical"

	// KeyExchangeRSA names static RSA key transport. A cipher suite selects it;
	// it appears only in records and is never a valid level value.
	KeyExchangeRSA   = "rsa"
	KeyExchangeECDHE = "ecdhe"
)

// Version is one protocol version the engine can be pinned to.
type Version struct {
	Name string
	ID   uint16
}

// KeyExchange is one selectable key exchange. Class is a descriptive label of
// the algorithm family and is never used to judge a result.
type KeyExchange struct {
	Name     string   `json:"name"`
	Class    string   `json:"class"`
	Versions []string `json:"versions"`
	id       tls.CurveID
}

type CipherSuite struct {
	Name         string   `json:"name"`
	Versions     []string `json:"versions"`
	KeyExchange  string   `json:"key_exchange,omitempty"`
	Controllable bool     `json:"controllable"`
	id           uint16
}

type CertificateAlgorithm struct {
	Name     string   `json:"name"`
	Class    string   `json:"class"`
	Versions []string `json:"versions"`
}

// Engine identifies the TLS implementation. Nothing else in the API, the
// catalog or the record format assumes there is only one.
type Engine struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Catalog struct {
	Engine                Engine                 `json:"engine"`
	Versions              []string               `json:"versions"`
	KeyExchanges          []KeyExchange          `json:"key_exchanges"`
	CipherSuites          []CipherSuite          `json:"cipher_suites"`
	CertificateAlgorithms []CertificateAlgorithm `json:"certificate_algorithms"`
}

var versions = []Version{
	{"TLS1.0", tls.VersionTLS10},
	{"TLS1.1", tls.VersionTLS11},
	{"TLS1.2", tls.VersionTLS12},
	{"TLS1.3", tls.VersionTLS13},
}

var (
	allVersions    = []string{"TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"}
	tls13Only      = []string{"TLS1.3"}
	tls12AndLater  = []string{"TLS1.2", "TLS1.3"}
	keyExchangeSet = []KeyExchange{
		{Name: "X25519MLKEM768", Class: ClassPQHybrid, Versions: tls13Only, id: tls.X25519MLKEM768},
		{Name: "SecP256r1MLKEM768", Class: ClassPQHybrid, Versions: tls13Only, id: tls.SecP256r1MLKEM768},
		{Name: "SecP384r1MLKEM1024", Class: ClassPQHybrid, Versions: tls13Only, id: tls.SecP384r1MLKEM1024},
		{Name: "MLKEM1024", Class: ClassPQ, Versions: tls13Only, id: tls.MLKEM1024},
		{Name: "x25519", Class: ClassClassical, Versions: allVersions, id: tls.X25519},
		{Name: "secp256r1", Class: ClassClassical, Versions: allVersions, id: tls.CurveP256},
		{Name: "secp384r1", Class: ClassClassical, Versions: allVersions, id: tls.CurveP384},
		{Name: "secp521r1", Class: ClassClassical, Versions: allVersions, id: tls.CurveP521},
	}
	// The version sets are claims about the engine, checked in both roles by the
	// catalog conformance test rather than trusted.
	certificateSet = []CertificateAlgorithm{
		{Name: "ml-dsa-44", Class: ClassPQ, Versions: tls13Only},
		{Name: "ml-dsa-65", Class: ClassPQ, Versions: tls13Only},
		{Name: "ml-dsa-87", Class: ClassPQ, Versions: tls13Only},
		{Name: "rsa-2048", Class: ClassClassical, Versions: allVersions},
		{Name: "rsa-3072", Class: ClassClassical, Versions: allVersions},
		{Name: "rsa-4096", Class: ClassClassical, Versions: allVersions},
		{Name: "ecdsa-p256", Class: ClassClassical, Versions: allVersions},
		{Name: "ecdsa-p384", Class: ClassClassical, Versions: allVersions},
		{Name: "ecdsa-p521", Class: ClassClassical, Versions: allVersions},
		{Name: "ed25519", Class: ClassClassical, Versions: tls12AndLater},
	}
)

var (
	catalogOnce sync.Once
	catalog     Catalog
)

// Current returns the catalog of this build. It is the single source for
// validation, capability export, records and documentation.
func Current() Catalog {
	catalogOnce.Do(func() {
		catalog = Catalog{
			Engine:                Engine{Name: "go-crypto-tls", Version: runtime.Version()},
			Versions:              slices.Clone(allVersions),
			KeyExchanges:          slices.Clone(keyExchangeSet),
			CertificateAlgorithms: slices.Clone(certificateSet),
			CipherSuites:          engineCipherSuites(),
		}
	})
	return catalog
}

// ObserveOnly lists, for each role Interceptor plays, what this engine decides
// for itself: a level cannot choose or restrict it.
type ObserveOnly struct {
	Server []string `json:"server"`
	Client []string `json:"client"`
}

// EngineObserveOnly returns the engine's uncontrollable properties by name.
func EngineObserveOnly() ObserveOnly {
	return ObserveOnly{
		Server: []string{"tls13_cipher_suite"},
		Client: []string{"offered_key_shares", "offered_signature_schemes", "tls13_cipher_suite"},
	}
}

// engineCipherSuites derives the suite list from the engine's own secure and
// insecure lists, so no suite table is maintained by hand.
func engineCipherSuites() []CipherSuite {
	var result []CipherSuite
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		entry := CipherSuite{Name: suite.Name, id: suite.ID}
		tls13 := false
		for _, version := range suite.SupportedVersions {
			if name := VersionName(version); name != "" {
				entry.Versions = append(entry.Versions, name)
			}
			if version == tls.VersionTLS13 {
				tls13 = true
			}
		}
		switch {
		case tls13:
			// The engine does not let TLS 1.3 suites be chosen or restricted.
		case strings.HasPrefix(suite.Name, "TLS_ECDHE_"):
			entry.KeyExchange, entry.Controllable = KeyExchangeECDHE, true
		case strings.HasPrefix(suite.Name, "TLS_RSA_"):
			entry.KeyExchange, entry.Controllable = KeyExchangeRSA, true
		default:
			continue
		}
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// VersionName returns the catalog name of a protocol version, or "".
func VersionName(id uint16) string {
	for _, version := range versions {
		if version.ID == id {
			return version.Name
		}
	}
	return ""
}

func versionID(name string) (uint16, bool) {
	for _, version := range versions {
		if version.Name == name {
			return version.ID, true
		}
	}
	return 0, false
}

func keyExchangeByName(name string) (KeyExchange, bool) {
	for _, entry := range keyExchangeSet {
		if entry.Name == name {
			return entry, true
		}
	}
	return KeyExchange{}, false
}

func cipherSuiteByName(name string) (CipherSuite, bool) {
	for _, entry := range Current().CipherSuites {
		if entry.Name == name {
			return entry, true
		}
	}
	return CipherSuite{}, false
}

// CertificateAlgorithmByName reports whether name is a catalog certificate
// algorithm. Names are case-sensitive.
func CertificateAlgorithmByName(name string) (CertificateAlgorithm, bool) {
	for _, entry := range certificateSet {
		if entry.Name == name {
			return entry, true
		}
	}
	return CertificateAlgorithm{}, false
}

// registryNumber formats a value the catalog does not know.
func registryNumber(id uint16) string { return fmt.Sprintf("0x%04x", id) }

// VersionLabel names an offered or negotiated version, by registry number when
// the catalog does not know it.
func VersionLabel(id uint16) string {
	if name := VersionName(id); name != "" {
		return name
	}
	return registryNumber(id)
}

// KeyExchangeLabel names a supported group.
func KeyExchangeLabel(id uint16) string {
	for _, entry := range keyExchangeSet {
		if uint16(entry.id) == id {
			return entry.Name
		}
	}
	return registryNumber(id)
}

// CipherSuiteLabel names a cipher suite.
func CipherSuiteLabel(id uint16) string {
	for _, entry := range Current().CipherSuites {
		if entry.id == id {
			return entry.Name
		}
	}
	return registryNumber(id)
}

// SignatureSchemeLabel names a signature scheme using the engine's own name.
func SignatureSchemeLabel(id uint16) string {
	name := tls.SignatureScheme(id).String()
	if strings.HasPrefix(name, "SignatureScheme(") {
		return registryNumber(id)
	}
	return name
}

func cipherSuiteKeyExchange(id uint16) string {
	for _, entry := range Current().CipherSuites {
		if entry.id == id {
			return entry.KeyExchange
		}
	}
	return ""
}
