package adaptive

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
)

func TestSealedEnvironmentAlwaysListsTheSameUsers(t *testing.T) {
	directory := t.TempDir()
	if err := os.CopyFS(directory, os.DirFS("../../examples/reference-environment")); err != nil {
		t.Fatal(err)
	}
	var manifests []CapabilityManifest
	for _, sealedAt := range []time.Time{time.Unix(1, 0), time.Unix(2, 0)} {
		lock, report, err := environment.Seal(directory, sealedAt)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := BuildCapabilityManifest(report.Blueprint, lock.EnvironmentDigest, lock.ApplicationDigest)
		if err != nil {
			t.Fatal(err)
		}
		manifests = append(manifests, manifest)
	}
	if manifests[0].Digest != manifests[1].Digest {
		t.Fatal("sealing the same Blueprint twice changed its manifest")
	}
	raw, _ := json.Marshal(manifests[0])
	// Operator recomputes the digest from the field order, so the position is
	// part of the agreement: after file_namespaces, before oracle_types.
	if !strings.Contains(string(raw), `,"identities":[{"id":"alice","sign_in":"bearer_token"}],"oracle_types":`) {
		t.Fatalf("unexpected identities: %s", raw)
	}
}

func TestUsersAreListedOnlyWithInboundIdentity(t *testing.T) {
	blueprint := &environment.Blueprint{Filesystem: environment.Filesystem{InjectionNamespaces: []environment.FileInjectionNamespace{{ID: "inbox"}}},
		Identity: environment.Identity{Principals: []environment.IdentityPrincipal{
			{ID: "bob", Kind: "user", Issuer: "issuer", APIKey: "synthetic-key-bob", Claims: map[string]any{"role": "synthetic-claim"}},
			{ID: "alice", Kind: "user", Issuer: "issuer", APIKey: "synthetic-key-alice", Description: "An ordinary customer"},
			{ID: "worker", Kind: "service", Issuer: "issuer"},
		}}}
	build := func() string {
		t.Helper()
		manifest, err := BuildCapabilityManifest(blueprint, "environment", "application")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(manifest)
		return string(raw)
	}
	if raw := build(); strings.Contains(raw, "identities") || strings.Contains(raw, "alice") {
		t.Fatalf("users were listed without identity.inbound: %s", raw)
	}
	blueprint.Identity.Inbound = &environment.InboundIdentity{SignIn: environment.SignInAPIKey, ApplicationHeader: "X-Synthetic-Header"}
	raw := build()
	if !strings.Contains(raw, `"file_namespaces":[{"id":"inbox","allow_create":false}],"identities":[{"id":"alice","sign_in":"api_key","description":"An ordinary customer"},{"id":"bob","sign_in":"api_key"}],"oracle_types":`) {
		t.Fatalf("unexpected identities: %s", raw)
	}
	for _, private := range []string{"synthetic-key", "synthetic-claim", "X-Synthetic-Header", "issuer"} {
		if strings.Contains(raw, private) {
			t.Errorf("the manifest holds %q", private)
		}
	}
}
