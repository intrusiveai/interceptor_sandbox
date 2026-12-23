package tlsprofile

import (
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	// DefaultLevelID is the built-in level that reproduces the behavior of an
	// environment that declares no levels. It cannot be redefined.
	DefaultLevelID = "interceptor-default"

	BehaviorNegotiate = "negotiate"
	BehaviorWithhold  = "withhold"
	BehaviorRefuse    = "refuse"

	ClientAuthNone    = "none"
	ClientAuthRequest = "request"
	ClientAuthRequire = "require"

	RoleServer = "server"
	RoleClient = "client"

	// HandshakeTimeout is the deadline of every handshake in either role.
	HandshakeTimeout = 10 * time.Second
)

// Level is a named, explicit selection from the catalog. It is declared once
// in the Blueprint and applied exactly as declared.
type Level struct {
	ID           string   `yaml:"id" json:"id"`
	Behavior     string   `yaml:"behavior,omitempty" json:"behavior,omitempty"`
	MinVersion   string   `yaml:"min_version,omitempty" json:"min_version,omitempty"`
	MaxVersion   string   `yaml:"max_version,omitempty" json:"max_version,omitempty"`
	KeyExchanges []string `yaml:"key_exchanges,omitempty" json:"key_exchanges,omitempty"`
	CipherSuites []string `yaml:"cipher_suites,omitempty" json:"cipher_suites,omitempty"`
	Certificate  string   `yaml:"certificate,omitempty" json:"certificate,omitempty"`
	ClientAuth   string   `yaml:"client_auth,omitempty" json:"client_auth,omitempty"`
}

// Negotiates reports whether the level performs a handshake.
func (l Level) Negotiates() bool { return l.Behavior == "" || l.Behavior == BehaviorNegotiate }

var (
	defaultsOnce         sync.Once
	defaultKeyExchanges  []string
	defaultCipherSuiteID []uint16
	defaultsErr          error
)

// engineDefaults reads the engine's default key exchanges and TLS 1.2 cipher
// suites from a client hello produced by an unconfigured engine client, so the
// defaults are never copied into a table here.
func engineDefaults() ([]string, []uint16, error) {
	defaultsOnce.Do(func() {
		local, remote := net.Pipe()
		defer local.Close()
		defer remote.Close()
		go func() {
			_ = tls.Client(remote, &tls.Config{ServerName: EphemeralHostname}).Handshake()
		}()
		_ = local.SetDeadline(time.Now().Add(HandshakeTimeout))
		_, message, err := readClientHello(local)
		if err != nil {
			defaultsErr = fmt.Errorf("read the engine's default client hello: %w", err)
			return
		}
		hello, err := parseClientHello(message)
		if err != nil {
			defaultsErr = err
			return
		}
		for _, group := range hello.groups {
			if name := KeyExchangeLabel(group); name != registryNumber(group) {
				defaultKeyExchanges = append(defaultKeyExchanges, name)
			}
		}
		for _, suite := range hello.cipherSuites {
			if cipherSuiteKeyExchange(suite) != "" {
				defaultCipherSuiteID = append(defaultCipherSuiteID, suite)
			}
		}
	})
	return defaultKeyExchanges, defaultCipherSuiteID, defaultsErr
}

// DefaultLevel returns interceptor-default with every default expanded:
// TLS 1.2 to 1.3 and the engine's default key exchanges and suites. certificate
// is the first declared certificate algorithm, presented as a server; as a
// client this level presents no certificate.
func DefaultLevel(certificate string) (Level, error) {
	keyExchanges, _, err := engineDefaults()
	if err != nil {
		return Level{}, err
	}
	return Level{ID: DefaultLevelID, MinVersion: "TLS1.2", MaxVersion: "TLS1.3", KeyExchanges: slices.Clone(keyExchanges), Certificate: certificate}.Resolved()
}

// Validate applies the structural rules. Whether the listed algorithms can
// actually complete a handshake is decided by the engine in Check.
func (l Level) Validate(certificateAlgorithms []string) error {
	fail := func(format string, arguments ...any) error {
		return fmt.Errorf("encryption level %q: %s", l.ID, fmt.Sprintf(format, arguments...))
	}
	switch l.Behavior {
	case "", BehaviorNegotiate:
	case BehaviorWithhold, BehaviorRefuse:
		if l.MinVersion != "" || l.MaxVersion != "" || len(l.KeyExchanges) != 0 || len(l.CipherSuites) != 0 || l.Certificate != "" || l.ClientAuth != "" {
			return fail("behavior %q may declare only id and behavior", l.Behavior)
		}
		return nil
	default:
		return fail("behavior %q is not negotiate, withhold or refuse", l.Behavior)
	}
	minimum, ok := versionID(l.MinVersion)
	if !ok {
		return fail("min_version %q is not a catalog protocol version", l.MinVersion)
	}
	maximum, ok := versionID(l.MaxVersion)
	if !ok {
		return fail("max_version %q is not a catalog protocol version", l.MaxVersion)
	}
	if minimum > maximum {
		return fail("min_version %s exceeds max_version %s", l.MinVersion, l.MaxVersion)
	}
	seen := map[string]bool{}
	for _, name := range l.KeyExchanges {
		if _, known := keyExchangeByName(name); !known {
			return fail("key_exchanges value %q is not a catalog key exchange", name)
		}
		if seen[name] {
			return fail("key_exchanges repeats %q", name)
		}
		seen[name] = true
	}
	if len(l.CipherSuites) != 0 && minimum == tls.VersionTLS13 {
		return fail("cipher_suites applies to TLS 1.2 and earlier and has no effect when min_version is TLS1.3")
	}
	onlyRSA := len(l.CipherSuites) != 0
	seen = map[string]bool{}
	for _, name := range l.CipherSuites {
		suite, known := cipherSuiteByName(name)
		if !known {
			return fail("cipher_suites value %q is not a catalog cipher suite", name)
		}
		if !suite.Controllable {
			return fail("cipher_suites value %q is a TLS 1.3 suite, which the engine does not let a level choose", name)
		}
		if seen[name] {
			return fail("cipher_suites repeats %q", name)
		}
		seen[name] = true
		if suite.KeyExchange != KeyExchangeRSA {
			onlyRSA = false
		}
	}
	if len(l.KeyExchanges) == 0 && (!onlyRSA || maximum > tls.VersionTLS12) {
		return fail("key_exchanges may be empty only when max_version is at most TLS1.2 and every cipher suite uses rsa key exchange")
	}
	if l.Certificate != "" {
		if _, known := CertificateAlgorithmByName(l.Certificate); !known {
			return fail("certificate %q is not a catalog certificate algorithm", l.Certificate)
		}
		if !slices.Contains(certificateAlgorithms, l.Certificate) {
			return fail("certificate %q is not declared in network.tls.certificate_algorithms", l.Certificate)
		}
	}
	switch l.ClientAuth {
	case "", ClientAuthNone, ClientAuthRequest, ClientAuthRequire:
	default:
		return fail("client_auth %q is not none, request or require", l.ClientAuth)
	}
	return nil
}

// ValidateRole applies the rules that depend on where a level is used.
func (l Level) ValidateRole(role string) error {
	fail := func(format string, arguments ...any) error {
		return fmt.Errorf("encryption level %q: %s", l.ID, fmt.Sprintf(format, arguments...))
	}
	if role == RoleClient {
		if !l.Negotiates() {
			return fail("behavior %q cannot be used on an application listener", l.Behavior)
		}
		if l.ClientAuth != "" && l.ClientAuth != ClientAuthNone {
			return fail("client_auth cannot be used on an application listener")
		}
		return nil
	}
	if l.Negotiates() && l.Certificate == "" {
		return fail("certificate is required for a level that a service uses")
	}
	return nil
}

// Resolved returns the level with every default expanded to concrete catalog
// names, which is the form that is applied and exported.
func (l Level) Resolved() (Level, error) {
	if !l.Negotiates() {
		return Level{ID: l.ID, Behavior: l.Behavior}, nil
	}
	resolved := l
	resolved.Behavior = BehaviorNegotiate
	resolved.KeyExchanges = slices.Clone(l.KeyExchanges)
	if resolved.ClientAuth == "" {
		resolved.ClientAuth = ClientAuthNone
	}
	minimum, _ := versionID(l.MinVersion)
	maximum, _ := versionID(l.MaxVersion)
	resolved.CipherSuites = slices.Clone(l.CipherSuites)
	if len(l.CipherSuites) == 0 && minimum < tls.VersionTLS13 {
		_, suites, err := engineDefaults()
		if err != nil {
			return Level{}, err
		}
		for _, id := range suites {
			for _, entry := range Current().CipherSuites {
				if entry.id != id {
					continue
				}
				for _, version := range entry.Versions {
					if value, _ := versionID(version); value >= minimum && value <= maximum {
						resolved.CipherSuites = append(resolved.CipherSuites, entry.Name)
						break
					}
				}
			}
		}
	}
	// The engine ignores the order of both lists, and its own default order
	// depends on the processor. Sorted, the applied form is the same everywhere.
	slices.Sort(resolved.KeyExchanges)
	slices.Sort(resolved.CipherSuites)
	return resolved, nil
}

// config returns the engine configuration common to both roles. The level
// must be resolved. Everything a level specifies is set explicitly; nothing is
// left to an engine default or a GODEBUG setting.
func (l Level) config() (*tls.Config, error) {
	minimum, ok := versionID(l.MinVersion)
	maximum, okMaximum := versionID(l.MaxVersion)
	if !ok || !okMaximum {
		return nil, fmt.Errorf("encryption level %q has no protocol range", l.ID)
	}
	configuration := &tls.Config{MinVersion: minimum, MaxVersion: maximum, SessionTicketsDisabled: true}
	for _, name := range l.KeyExchanges {
		entry, known := keyExchangeByName(name)
		if !known {
			return nil, fmt.Errorf("encryption level %q: key exchange %q is not in the catalog", l.ID, name)
		}
		configuration.CurvePreferences = append(configuration.CurvePreferences, entry.id)
	}
	for _, name := range l.CipherSuites {
		entry, known := cipherSuiteByName(name)
		if !known {
			return nil, fmt.Errorf("encryption level %q: cipher suite %q is not in the catalog", l.ID, name)
		}
		configuration.CipherSuites = append(configuration.CipherSuites, entry.id)
	}
	return configuration, nil
}

// permitsVersion, permitsKeyExchange and permitsCipherSuite compare a client
// hello with the level. They describe how a handshake ended; they never decide
// whether it is allowed to proceed, which is the engine's job.
func (l Level) permitsVersion(id uint16) bool {
	minimum, _ := versionID(l.MinVersion)
	maximum, _ := versionID(l.MaxVersion)
	return id >= minimum && id <= maximum
}

func (l Level) permitsKeyExchange(id uint16) bool {
	return slices.Contains(l.KeyExchanges, KeyExchangeLabel(id))
}

func (l Level) permitsCipherSuite(id uint16) bool {
	return slices.Contains(l.CipherSuites, CipherSuiteLabel(id))
}

// commonGround reports whether the hello and the level share a protocol
// version and, at that version, a key exchange or cipher suite.
func (l Level) commonGround(hello clientHello) bool {
	for index := len(versions) - 1; index >= 0; index-- {
		version := versions[index].ID
		if !l.permitsVersion(version) || !hello.offersVersion(version) {
			continue
		}
		if version == tls.VersionTLS13 {
			return slices.ContainsFunc(hello.groups, l.permitsKeyExchange)
		}
		groups := slices.ContainsFunc(hello.groups, l.permitsKeyExchange)
		for _, suite := range hello.cipherSuites {
			if !l.permitsCipherSuite(suite) {
				continue
			}
			if cipherSuiteKeyExchange(suite) == KeyExchangeRSA || groups {
				return true
			}
		}
		return false
	}
	return false
}
