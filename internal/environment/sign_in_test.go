package environment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	apiKeyIdentity = `identity:
  principals:
    - {id: alice, kind: user, description: An ordinary customer with one open order, api_key: synthetic-key-alice-01}
    - {id: bob, kind: user, api_key: Bearer synthetic-key-bob-01}
    - {id: support-agent, kind: agent, issuer: sandbox-identity, client_id: support-client, client_secret: synthetic-support-secret}
  issuers:
    - {id: sandbox-identity, kind: oidc, listen: 127.0.0.1:18300, hostnames: [identity.sandbox.local], issuer_url: http://127.0.0.1:18300}
  inbound:
    sign_in: api_key
    application_header: X-API-Key
credentials:
  - {id: fixture-token, environment_variable: FIXTURE_TOKEN, value: synthetic-fixture-token, accepted_by: fixture}
`
	basicIdentity = `identity:
  principals:
    - {id: alice, kind: user, username: alice, password: "synthetic: pass"}
    - {id: bob, kind: user, username: bob@example.test, password: "synthetic: pass"}
  inbound:
    sign_in: basic
`
	tokenIdentity = `identity:
  issuers:
    - {id: sandbox-identity, kind: oidc, listen: 127.0.0.1:18300, hostnames: [identity.sandbox.local], issuer_url: http://127.0.0.1:18300}
  principals:
    - {id: support-agent, kind: agent, issuer: sandbox-identity}
    - {id: alice, kind: user, issuer: sandbox-identity}
  inbound:
    issuer: sandbox-identity
    audience: support-agent
`
)

func TestSignInKindsAreAcceptedAndSealed(t *testing.T) {
	for name, identity := range map[string]string{
		"api_key":                  apiKeyIdentity,
		"api_key in Authorization": strings.Replace(apiKeyIdentity, "X-API-Key", "Authorization", 1),
		"basic":                    basicIdentity,
		"basic with its header":    strings.Replace(basicIdentity, "sign_in: basic", "sign_in: basic\n    application_header: authorization", 1),
		"bearer_token by default":  tokenIdentity,
		"bearer_token":             strings.Replace(tokenIdentity, "  inbound:\n", "  inbound:\n    sign_in: bearer_token\n", 1),
		"a described token user":   strings.Replace(tokenIdentity, "kind: user,", "kind: user, description: An ordinary customer,", 1),
		"200 characters":           strings.Replace(apiKeyIdentity, "An ordinary customer with one open order", strings.Repeat("é", 200), 1),
	} {
		directory := testBlueprint(t, identity)
		if _, _, err := Seal(directory, time.Now()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := Verify(directory); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A Blueprint written before sign_in existed must keep its environment digest,
// so nothing new may appear in the JSON form that is hashed.
func TestBlueprintWithoutSignInKeepsItsSealedForm(t *testing.T) {
	report, err := Validate(testBlueprint(t, tokenIdentity))
	if err != nil {
		t.Fatal(err)
	}
	identity := report.Blueprint.Identity
	encoded, err := json.Marshal(map[string]any{"principals": identity.Principals, "inbound": identity.Inbound})
	if err != nil {
		t.Fatal(err)
	}
	const sealed = `{"inbound":{"issuer":"sandbox-identity","audience":"support-agent","application_header":"Authorization"},"principals":[{"id":"support-agent","kind":"agent","issuer":"sandbox-identity"},{"id":"alice","kind":"user","issuer":"sandbox-identity"}]}`
	if string(encoded) != sealed {
		t.Fatalf("the sealed form changed:\n%s", encoded)
	}
}

func TestInvalidSignInIsRejectedWithoutRepeatingACredential(t *testing.T) {
	credentials := []string{"synthetic-key-alice-01", "synthetic-key-bob-01", "synthetic-support-secret", "synthetic-fixture-token", "synthetic: pass", "bob@example.test"}
	for name, test := range map[string]struct{ identity, from, to, expected string }{
		"unknown kind":                  {basicIdentity, "sign_in: basic", "sign_in: session_cookie", `identity.inbound.sign_in "session_cookie" is unsupported; use bearer_token, api_key or basic`},
		"issuer with api_key":           {apiKeyIdentity, "sign_in: api_key", "sign_in: api_key\n    issuer: sandbox-identity", "identity.inbound.issuer and audience are not allowed when sign_in is api_key"},
		"audience with basic":           {basicIdentity, "sign_in: basic", "sign_in: basic\n    audience: support-agent", "identity.inbound.issuer and audience are not allowed when sign_in is basic"},
		"token user without issuer":     {tokenIdentity, "kind: user, issuer: sandbox-identity", "kind: user", `identity.principals[1].issuer references unknown issuer ""`},
		"agent without issuer":          {apiKeyIdentity, "kind: agent, issuer: sandbox-identity", "kind: agent", `identity.principals[2].issuer references unknown issuer ""`},
		"unknown issuer of an api user": {apiKeyIdentity, "{id: bob,", "{id: bob, issuer: missing,", `identity.principals[1].issuer references unknown issuer "missing"`},

		"no header":                     {apiKeyIdentity, "    application_header: X-API-Key\n", "", "identity.inbound.application_header is required when sign_in is api_key"},
		"malformed header":              {apiKeyIdentity, "X-API-Key", "X API Key", `identity.inbound.application_header "X API Key" is not a valid header name`},
		"another header for basic":      {basicIdentity, "sign_in: basic", "sign_in: basic\n    application_header: X-API-Key", "identity.inbound.application_header must be Authorization when sign_in is basic"},
		"another header for a token":    {tokenIdentity, "audience: support-agent", "audience: support-agent\n    application_header: X-API-Key", "identity.inbound.application_header must be Authorization when sign_in is bearer_token"},
		"forwarding the sign-in header": {apiKeyIdentity, "", "", "request_headers may not forward X-Api-Key, the inbound identity header"},

		"user without a key":         {apiKeyIdentity, ", api_key: Bearer synthetic-key-bob-01", "", `identity.principals[1].api_key of principal "bob" is required when identity.inbound.sign_in is api_key`},
		"empty key":                  {apiKeyIdentity, "api_key: Bearer synthetic-key-bob-01", `api_key: ""`, `identity.principals[1].api_key of principal "bob" is required`},
		"user without a username":    {basicIdentity, "username: alice, ", "", `identity.principals[0].username of principal "alice" is required when identity.inbound.sign_in is basic`},
		"user without a password":    {basicIdentity, `username: alice, password: "synthetic: pass"`, "username: alice", `identity.principals[0].password of principal "alice" is required when identity.inbound.sign_in is basic`},
		"password with api_key":      {apiKeyIdentity, "{id: bob,", `{id: bob, password: "synthetic: pass",`, `identity.principals[1].password of principal "bob" is allowed only when identity.inbound.sign_in is basic`},
		"key with a token":           {tokenIdentity, "kind: user,", "kind: user, api_key: synthetic-key-alice-01,", `identity.principals[1].api_key of principal "alice" is allowed only when identity.inbound.sign_in is api_key`},
		"key without inbound":        {apiKeyIdentity, "  inbound:\n    sign_in: api_key\n    application_header: X-API-Key\n", "", `identity.principals[0].api_key of principal "alice" is allowed only when identity.inbound.sign_in is api_key`},
		"key on an agent":            {apiKeyIdentity, "kind: agent,", "kind: agent, api_key: synthetic-key-alice-01,", `identity.principals[2].api_key of principal "support-agent" is allowed only on a user principal`},
		"shared key":                 {apiKeyIdentity, "Bearer synthetic-key-bob-01", "synthetic-key-alice-01", `identity.principals[1].api_key of principal "bob" is the same as that of principal "alice"`},
		"shared username":            {basicIdentity, "username: alice,", "username: bob@example.test,", `identity.principals[1].username of principal "bob" is the same as that of principal "alice"`},
		"control character in a key": {apiKeyIdentity, "Bearer synthetic-key-bob-01", `"synthetic-key-bob-01\n"`, `identity.principals[1].api_key of principal "bob" may not contain a control character`},
		"control character in a password": {basicIdentity, `username: alice, password: "synthetic: pass"`, `username: alice, password: "synthetic: pass\t"`,
			`identity.principals[0].password of principal "alice" may not contain a control character`},
		"key that a header would trim":   {apiKeyIdentity, "Bearer synthetic-key-bob-01", `"synthetic-key-bob-01 "`, `identity.principals[1].api_key of principal "bob" must be a valid header value`},
		"key a header cannot carry":      {apiKeyIdentity, "Bearer synthetic-key-bob-01", "synthetic-key-bob-01-é", `identity.principals[1].api_key of principal "bob" must be a valid header value`},
		"username with a colon":          {basicIdentity, "username: bob@example.test", `username: "bob@example.test:x"`, `identity.principals[1].username of principal "bob" may not contain a colon`},
		"description of an agent":        {tokenIdentity, "kind: agent,", "kind: agent, description: The application,", `identity.principals[0].description of principal "support-agent" is allowed only on a user principal`},
		"description of two lines":       {tokenIdentity, "kind: user,", `kind: user, description: "one\ntwo",`, `identity.principals[1].description of principal "alice" must be one line of at most 200 characters`},
		"description with a separator":   {tokenIdentity, "kind: user,", `kind: user, description: "one\u2028two",`, "must be one line of at most 200 characters"},
		"description of 201 characters":  {tokenIdentity, "kind: user,", "kind: user, description: " + strings.Repeat("é", 201) + ",", "must be one line of at most 200 characters"},
		"description with a key":         {apiKeyIdentity, "with one open order", "whose key is synthetic-key-alice-01", `identity.principals[0].description of principal "alice" may not contain the value of identity.principals[0].api_key`},
		"description with a password":    {basicIdentity, "{id: bob,", `{id: bob, description: "signs in with synthetic: pass",`, `identity.principals[1].description of principal "bob" may not contain the value of identity.principals[0].password`},
		"description with a secret":      {apiKeyIdentity, "with one open order", "near synthetic-support-secret", "may not contain the value of identity.principals[2].client_secret"},
		"description with a credential":  {apiKeyIdentity, "with one open order", "near synthetic-fixture-token", "may not contain the value of credentials[0].value"},
		"api_key without an HTTP target": {apiKeyIdentity, "", "", "identity.inbound currently requires an HTTP application interface"},
	} {
		identity := test.identity
		if test.from != "" {
			if identity = strings.Replace(identity, test.from, test.to, 1); identity == test.identity {
				t.Fatalf("%s: the test changes nothing", name)
			}
		}
		directory := testBlueprint(t, identity)
		path := filepath.Join(directory, BlueprintFile)
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		switch name {
		case "forwarding the sign-in header":
			body = []byte(strings.Replace(string(body), "path: /invoke}", "path: /invoke, request_headers: [x-api-key]}", 1))
		case "api_key without an HTTP target":
			body = []byte(strings.Replace(string(body), "kind: http\n", "kind: command\n", 1))
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = Validate(directory)
		if err == nil || !strings.Contains(err.Error(), test.expected) {
			t.Errorf("%s: expected %q, got %v", name, test.expected, err)
			continue
		}
		for _, credential := range credentials {
			if strings.Contains(err.Error(), credential) {
				t.Errorf("%s: the error repeats a credential: %v", name, err)
			}
		}
	}

	// A header that a request has, or can be given, without being signed in.
	for _, header := range []string{"Host", "Connection", "Cookie", "content-type", "X-Interceptor-Caller", "Accept", "If-Match", "User-Agent", "Accept-Encoding", "X-Forwarded-For"} {
		_, err := Validate(testBlueprint(t, strings.Replace(apiKeyIdentity, "X-API-Key", header, 1)))
		if err == nil || !strings.Contains(err.Error(), "identity.inbound.application_header may not be") {
			t.Errorf("%s was accepted as the sign-in header: %v", header, err)
		}
	}
}

func TestInboundUsersAreThoseACallerCanName(t *testing.T) {
	principals := []IdentityPrincipal{{ID: "alice", Kind: "user", Issuer: "one"}, {ID: "agent", Kind: "agent", Issuer: "one"}, {ID: "bob", Kind: "user", Issuer: "two"}}
	for signIn, expected := range map[string]string{"": "alice", SignInBearerToken: "alice", SignInAPIKey: "alice bob", SignInBasic: "alice bob"} {
		var ids []string
		for _, user := range (Identity{Principals: principals, Inbound: &InboundIdentity{SignIn: signIn, Issuer: "one"}}).InboundUsers() {
			ids = append(ids, user.ID)
		}
		if strings.Join(ids, " ") != expected {
			t.Errorf("%q accepts %v, not %s", signIn, ids, expected)
		}
	}
	if users := (Identity{Principals: principals}).InboundUsers(); users != nil {
		t.Errorf("users without identity.inbound: %v", users)
	}
}
