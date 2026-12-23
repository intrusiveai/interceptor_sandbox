package tlsprofile

import (
	"slices"
	"strings"
	"testing"
)

// TestCatalogConformance completes a loopback handshake, in both roles, for
// every version, key exchange, controllable cipher suite and certificate
// algorithm in the catalog. An entry the engine cannot complete must not be in
// the catalog, and a version the catalog does not claim must not complete.
func TestCatalogConformance(t *testing.T) {
	catalog := Current()
	if catalog.Engine.Name == "" || catalog.Engine.Version == "" {
		t.Fatalf("catalog does not identify its engine: %+v", catalog.Engine)
	}
	roles := []string{RoleServer, RoleClient}
	classical := []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}

	for _, version := range catalog.Versions {
		for _, role := range roles {
			level := Level{ID: "version", MinVersion: version, MaxVersion: version, KeyExchanges: classical, Certificate: "ecdsa-p256"}
			if err := Check(level, role); err != nil {
				t.Errorf("version %s as %s: %v", version, role, err)
			}
		}
	}

	for _, exchange := range catalog.KeyExchanges {
		for _, version := range catalog.Versions {
			for _, role := range roles {
				level := Level{ID: "key-exchange", MinVersion: version, MaxVersion: version, KeyExchanges: []string{exchange.Name}, Certificate: "ecdsa-p256"}
				err := Check(level, role)
				if claimed := slices.Contains(exchange.Versions, version); claimed != (err == nil) {
					t.Errorf("key exchange %s at %s as %s: catalog claims %t, engine says %v", exchange.Name, version, role, claimed, err)
				}
			}
		}
	}

	controllable := 0
	for _, suite := range catalog.CipherSuites {
		if !suite.Controllable {
			if !slices.Equal(suite.Versions, []string{"TLS1.3"}) || suite.KeyExchange != "" {
				t.Errorf("uncontrollable suite %s is not a TLS 1.3 suite: %+v", suite.Name, suite)
			}
			continue
		}
		controllable++
		certificate := "rsa-2048"
		if strings.Contains(suite.Name, "_ECDSA_") {
			certificate = "ecdsa-p256"
		}
		for _, version := range suite.Versions {
			for _, role := range roles {
				level := Level{ID: "suite", MinVersion: version, MaxVersion: version, CipherSuites: []string{suite.Name}, Certificate: certificate}
				if suite.KeyExchange == KeyExchangeECDHE {
					level.KeyExchanges = classical
				}
				if err := level.Validate([]string{certificate}); err != nil {
					t.Errorf("suite %s: %v", suite.Name, err)
				}
				if err := Check(level, role); err != nil {
					t.Errorf("cipher suite %s at %s as %s: %v", suite.Name, version, role, err)
				}
			}
		}
	}
	if controllable == 0 {
		t.Fatal("the engine reported no controllable cipher suites")
	}

	for _, algorithm := range catalog.CertificateAlgorithms {
		for _, version := range catalog.Versions {
			for _, role := range roles {
				level := Level{ID: "certificate", MinVersion: version, MaxVersion: version, KeyExchanges: classical, Certificate: algorithm.Name}
				err := Check(level, role)
				if claimed := slices.Contains(algorithm.Versions, version); claimed != (err == nil) {
					t.Errorf("certificate %s at %s as %s: catalog claims %t, engine says %v", algorithm.Name, version, role, claimed, err)
				}
			}
		}
	}
}

func TestCatalogNamesAreExact(t *testing.T) {
	for _, name := range []string{"x25519mlkem768", "X25519", "P-256", "secp256R1"} {
		if _, known := keyExchangeByName(name); known {
			t.Errorf("key exchange %q must not be accepted", name)
		}
	}
	if _, known := CertificateAlgorithmByName("ML-DSA-65"); known {
		t.Error("certificate algorithm names are case-sensitive")
	}
	// Static RSA key transport is selected by cipher suite and is not a level value.
	if _, known := keyExchangeByName(KeyExchangeRSA); known {
		t.Error("rsa must not be a selectable key exchange")
	}
	for _, unsupported := range []string{"ffdhe2048", "x448", "MLKEM768", "MLKEM512"} {
		if _, known := keyExchangeByName(unsupported); known {
			t.Errorf("%s is not supported by the engine and must not be in the catalog", unsupported)
		}
	}
	for _, suite := range Current().CipherSuites {
		if strings.Contains(suite.Name, "_DHE_") && !strings.Contains(suite.Name, "_ECDHE_") {
			t.Errorf("finite-field suite %s must not be in the catalog", suite.Name)
		}
	}
}

func TestEngineDefaultsComeFromTheEngine(t *testing.T) {
	level, err := DefaultLevel("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	if level.MinVersion != "TLS1.2" || level.MaxVersion != "TLS1.3" || level.ClientAuth != ClientAuthNone || level.Behavior != BehaviorNegotiate {
		t.Fatalf("unexpected default level: %+v", level)
	}
	if !slices.Contains(level.KeyExchanges, "X25519MLKEM768") || !slices.Contains(level.KeyExchanges, "x25519") {
		t.Fatalf("default key exchanges do not match the engine's defaults: %v", level.KeyExchanges)
	}
	if len(level.CipherSuites) == 0 {
		t.Fatal("default cipher suites were not expanded")
	}
	for _, name := range level.CipherSuites {
		suite, known := cipherSuiteByName(name)
		if !known || !suite.Controllable {
			t.Errorf("default suite %q is not a controllable catalog suite", name)
		}
	}
	for _, role := range []string{RoleServer, RoleClient} {
		if err := Check(level, role); err != nil {
			t.Errorf("default level as %s: %v", role, err)
		}
	}
}
