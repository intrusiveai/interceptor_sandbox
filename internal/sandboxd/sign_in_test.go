package sandboxd

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/intrusive-ai/interceptor-sandbox/internal/adaptive"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/identity"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
)

const tokenIssuerURL = "http://identity.test"

// signInIdentities is one identity section for each kind of sign-in, each with
// the users alice and bob.
func signInIdentities() map[string]environment.Identity {
	issuer := environment.IdentityIssuer{ID: "sandbox-identity", Kind: "oidc", IssuerURL: tokenIssuerURL, AccessTokenTTLSeconds: 600}
	return map[string]environment.Identity{
		environment.SignInAPIKey: {
			Principals: []environment.IdentityPrincipal{{ID: "bob", Kind: "user", APIKey: "synthetic-key-bob"}, {ID: "alice", Kind: "user", APIKey: "Token synthetic-key-alice", Description: "An ordinary customer"}, {ID: "worker", Kind: "service"}},
			Inbound:    &environment.InboundIdentity{SignIn: environment.SignInAPIKey, ApplicationHeader: "X-API-Key"},
		},
		environment.SignInBasic: {
			Principals: []environment.IdentityPrincipal{{ID: "bob", Kind: "user", Username: "bob@example.test", Password: "synthetic: bob"}, {ID: "alice", Kind: "user", Username: "alice-login", Password: "synthetic-alice-é", Description: "An ordinary customer"}, {ID: "worker", Kind: "service"}},
			Inbound:    &environment.InboundIdentity{SignIn: environment.SignInBasic, ApplicationHeader: "Authorization"},
		},
		// Written without sign_in, as Blueprints were before the field existed.
		environment.SignInBearerToken: {
			Issuers:     []environment.IdentityIssuer{issuer},
			Principals:  []environment.IdentityPrincipal{{ID: "bob", Kind: "user", Issuer: issuer.ID}, {ID: "alice", Kind: "user", Issuer: issuer.ID, Description: "An ordinary customer"}, {ID: "worker", Kind: "agent", Issuer: issuer.ID, ClientID: "worker-client", ClientSecret: "synthetic-client-secret"}, {ID: "elsewhere", Kind: "user", Issuer: "another-issuer"}},
			Delegations: []environment.IdentityDelegation{{ID: "alice-tickets", Agent: "worker", User: "alice", Service: "tickets", Scopes: []string{"tickets:read"}}},
			Inbound:     &environment.InboundIdentity{Issuer: issuer.ID, Audience: "worker"},
		},
	}
}

// signInApplication answers with who asked, as an application that checks its
// callers would, and keeps the sign-in headers it received.
type signInApplication struct {
	*httptest.Server
	mu       sync.Mutex
	received []http.Header
	who      func(*http.Request) string
}

func (a *signInApplication) requests() []http.Header {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.received)
}

func signInServer(t *testing.T, config environment.Identity) (*Server, *signInApplication) {
	t.Helper()
	s, _ := nativeOperationServer(t)
	application := &signInApplication{}
	application.Server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		application.mu.Lock()
		application.received = append(application.received, request.Header.Clone())
		application.mu.Unlock()
		_, _ = io.WriteString(writer, application.who(request))
	}))
	t.Cleanup(application.Close)
	s.blueprint.Identity = config
	s.blueprint.Limits.MaxTurns = 100
	s.metadata.Limits.MaxTurns = 100
	s.blueprint.Application.Interface = environment.ApplicationInterface{Adapter: "http", TurnTimeoutMS: 10000,
		HTTP:       &environment.HTTPInterface{Listen: application.URL},
		Operations: []environment.ApplicationOperation{{ID: "orders", Method: "GET", Path: "/orders"}}}
	s.identities = map[string]*identity.Authority{}
	for _, issuer := range config.Issuers {
		authority, err := identity.NewAuthority(issuer, config.Principals, config.Grants, config.Delegations, nil, []environment.Service{{ID: "tickets", Authorization: &environment.ServiceAuthorization{Issuer: issuer.ID, Audience: "tickets", RequiredScopes: []string{"tickets:read"}, AllowDelegated: true}}}, s.recorder)
		if err != nil {
			t.Fatal(err)
		}
		s.identities[issuer.ID] = authority
	}
	application.who = func(request *http.Request) string {
		username, password, _ := request.BasicAuth()
		for _, user := range config.Principals {
			if user.APIKey != "" && request.Header.Get("X-API-Key") == user.APIKey || user.Password != "" && username == user.Username && password == user.Password {
				return user.ID
			}
		}
		if token, found := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer "); found && len(s.identities) > 0 {
			claims, err := s.identities[config.Inbound.Issuer].Verify(token)
			if err != nil || !slices.Equal(claims.Audience, []string{config.Inbound.Audience}) {
				return "invalid token"
			}
			return claims.Subject
		}
		return "nobody"
	}
	adapter, err := newHTTPApplicationAdapter(s)
	if err != nil {
		t.Fatal(err)
	}
	s.adapter = adapter
	return s, application
}

// credentialsOf lists every value that signs a user in, as declared and as
// sent, including the tokens the application received.
func credentialsOf(config environment.Identity, received []http.Header) []string {
	var credentials []string
	for _, user := range config.Principals {
		for _, value := range []string{user.APIKey, user.Password, user.ClientSecret} {
			if value != "" {
				credentials = append(credentials, value)
			}
		}
		if user.Password != "" {
			credentials = append(credentials, user.Username, base64.StdEncoding.EncodeToString([]byte(user.Username+":"+user.Password)))
		}
	}
	for _, header := range received {
		if token, found := strings.CutPrefix(header.Get("Authorization"), "Bearer "); found {
			credentials = append(credentials, token)
		}
	}
	return credentials
}

func TestRequestIsSentAsTheNamedUser(t *testing.T) {
	for kind, config := range signInIdentities() {
		t.Run(kind, func(t *testing.T) {
			s, application := signInServer(t, config)
			header := config.Inbound.Header()
			var replies []string

			// Both request paths: a turn, and a request to the application's URL
			// that tries to bring its own sign-in.
			turn := func(caller string) *httptest.ResponseRecorder {
				body, _ := json.Marshal(TurnRequest{Operation: "orders", CallerPrincipal: caller, Headers: map[string]string{header: "supplied-by-the-tester"}})
				response := httptest.NewRecorder()
				s.controlHandler().ServeHTTP(response, httptest.NewRequest("POST", "/v1/turns", strings.NewReader(string(body))))
				replies = append(replies, response.Body.String())
				return response
			}
			direct := func(caller string) *httptest.ResponseRecorder {
				request := httptest.NewRequest("GET", "/orders", nil)
				request.Header.Set(header, "supplied-by-the-tester")
				if caller != "" {
					request.Header.Set("X-Interceptor-Caller", caller)
				}
				response := httptest.NewRecorder()
				s.adapter.Handler().ServeHTTP(response, request)
				replies = append(replies, response.Body.String())
				return response
			}
			for _, caller := range []string{"alice", "bob", ""} {
				expected := caller
				if caller == "" {
					expected = "nobody"
				}
				var result Turn
				if response := turn(caller); json.Unmarshal(response.Body.Bytes(), &result) != nil || string(result.Body) != expected {
					t.Fatalf("a turn as %q was answered as %s", caller, response.Body)
				}
				if response := direct(caller); response.Body.String() != expected {
					t.Fatalf("a direct request as %q was answered as %s", caller, response.Body)
				}
			}
			received := application.requests()
			for index, request := range received {
				values, named := request[http.CanonicalHeaderKey(header)], index < 4
				if len(request["X-Interceptor-Caller"]) != 0 || named != (len(values) == 1) || !named && len(values) != 0 {
					t.Fatalf("request %d carried %q as %s", index, values, header)
				}
			}

			// A name that is not a user is refused before the application is
			// called and before a turn is used.
			used := s.metadata.Consumed.Turns
			for _, caller := range []string{"carol", "worker", "elsewhere"} {
				for path, response := range map[string]*httptest.ResponseRecorder{"turn": turn(caller), "direct request": direct(caller)} {
					if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid_caller_identity") || !strings.Contains(response.Body.String(), caller) {
						t.Fatalf("a %s as %s returned %d %s", path, caller, response.Code, response.Body)
					}
				}
			}
			if len(application.requests()) != len(received) || s.metadata.Consumed.Turns != used || used != 6 {
				t.Fatalf("a refused name reached the application or used a turn: %d turns", s.metadata.Consumed.Turns)
			}

			// One record for each signed-in request, naming the user and the kind.
			events, err := recording.VerifyFile(s.paths.Events)
			if err != nil {
				t.Fatal(err)
			}
			var attached []string
			for _, event := range events {
				if event.Kind == "caller_identity_attached" {
					attached = append(attached, string(event.Semantic))
				}
			}
			record := func(user string) string {
				if kind == environment.SignInBearerToken {
					return `{"audience":"worker","principal":"` + user + `","sign_in":"bearer_token"}`
				}
				return `{"principal":"` + user + `","sign_in":"` + kind + `"}`
			}
			if !slices.Equal(attached, []string{record("alice"), record("alice"), record("bob"), record("bob")}) {
				t.Fatalf("unexpected records: %v", attached)
			}

			// The manifest lists the same users, and no credential is recorded,
			// listed or returned.
			manifest, err := adaptive.BuildCapabilityManifest(s.blueprint, "environment", "application")
			if err != nil {
				t.Fatal(err)
			}
			listed, _ := json.Marshal(manifest.Identities)
			if string(listed) != `[{"id":"alice","sign_in":"`+kind+`","description":"An ordinary customer"},{"id":"bob","sign_in":"`+kind+`"}]` {
				t.Fatalf("unexpected identities: %s", listed)
			}
			whole, _ := json.Marshal(manifest)
			evidence, err := os.ReadFile(s.paths.Events)
			if err != nil {
				t.Fatal(err)
			}
			for _, credential := range credentialsOf(config, received) {
				for place, content := range map[string]string{"manifest": string(whole), "evidence": string(evidence), "replies": strings.Join(replies, "\n")} {
					if strings.Contains(content, credential) {
						t.Errorf("the %s holds the credential %q", place, credential)
					}
				}
			}
		})
	}
}

func TestCallerTokenNeedsAnApplicationThatUsesTokens(t *testing.T) {
	for kind, config := range signInIdentities() {
		s, application := signInServer(t, config)
		response := httptest.NewRecorder()
		s.controlHandler().ServeHTTP(response, httptest.NewRequest("POST", "/v1/identity/caller-tokens", strings.NewReader(`{"principal":"alice"}`)))
		if kind != environment.SignInBearerToken {
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "the application does not use tokens; identity.inbound.sign_in is "+kind) {
				t.Errorf("%s: %d %s", kind, response.Code, response.Body)
			}
			continue
		}
		var issued struct {
			Token string `json:"access_token"`
		}
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &issued) != nil {
			t.Fatalf("%s: %d %s", kind, response.Code, response.Body)
		}

		// The token a request is signed in with can still be exchanged by the
		// application for one that acts for the user.
		direct := httptest.NewRequest("GET", "/orders", nil)
		direct.Header.Set("X-Interceptor-Caller", "alice")
		s.adapter.Handler().ServeHTTP(httptest.NewRecorder(), direct)
		attached := strings.TrimPrefix(application.requests()[0].Get("Authorization"), "Bearer ")
		for _, token := range []string{issued.Token, attached} {
			form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"worker-client"}, "client_secret": {"synthetic-client-secret"}, "subject_token": {token}, "scope": {"tickets:read"}, "resource": {"tickets"}}
			request := httptest.NewRequest("POST", tokenIssuerURL+"/token", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			exchanged := httptest.NewRecorder()
			s.identities[config.Inbound.Issuer].ServeHTTP(exchanged, request)
			if exchanged.Code != http.StatusOK {
				t.Fatalf("token exchange: %d %s", exchanged.Code, exchanged.Body)
			}
		}
	}
}

// Operator reads the list through capabilities.read, names a user in
// application.invoke, and can choose an encryption level for the same request.
func TestUserAndEncryptionLevelTogether(t *testing.T) {
	application := startInboundApplication(t, false, false)
	s, g, attempt := inboundServer(t, application)
	config := signInIdentities()[environment.SignInAPIKey]
	s.blueprint.Identity = config

	result := nativeCall(t, g, s, "capabilities", "capabilities.read", struct{}{}, nil)
	if result.Status != 200 {
		t.Fatalf("capabilities: %+v", result)
	}
	matchesContract(t, "adaptive.CapabilityManifest", result.Body)
	var manifest adaptive.CapabilityManifest
	if err := json.Unmarshal(result.Body, &manifest); err != nil || len(manifest.Identities) != 2 || manifest.Identities[0].ID != "alice" {
		t.Fatalf("capabilities did not list the users: %s %v", result.Body, err)
	}

	var bodies []string
	for index, level := range []string{"pq", "pq-with-certificate"} {
		result, turn := invoke(t, s, g, attempt, "as-alice-"+level, TurnRequest{Operation: "list-orders", CallerPrincipal: "alice", Connection: &ConnectionRequest{Level: level}})
		if turn.Status != "complete" || turn.Connection == nil || turn.Connection.Level != level || int(application.requests.Load()) != index+1 {
			t.Fatalf("invocation at %s: %+v %+v", level, result, turn)
		}
		if key := application.lastHeader.Load().(http.Header).Get("X-API-Key"); key != "Token synthetic-key-alice" {
			t.Fatalf("the application received the key %q at %s", key, level)
		}
		view := nativeCall(t, g, s, "observe-"+level, "observation.read", adaptive.ObservationRequest{TurnID: turn.ID}, &attempt)
		if view.Status != 200 {
			t.Fatalf("observation: %+v", view)
		}
		bodies = append(bodies, string(result.Body), string(view.Body))
	}
	// A handshake that fails says so, without the credential.
	result, turn := invoke(t, s, g, attempt, "as-alice-classical", TurnRequest{Operation: "list-orders", CallerPrincipal: "alice", Connection: &ConnectionRequest{Level: "classical-tls13"}})
	if turn.Status != "error" || turn.Connection == nil || turn.Connection.Level != "classical-tls13" {
		t.Fatalf("invocation: %+v %+v", result, turn)
	}
	bodies = append(bodies, string(result.Body))
	if _, turn = invoke(t, s, g, attempt, "as-nobody", TurnRequest{Operation: "list-orders", Connection: &ConnectionRequest{Level: "pq"}}); turn.Status != "complete" || application.lastHeader.Load().(http.Header).Get("X-API-Key") != "" {
		t.Fatalf("a request without a user was signed in: %+v", turn)
	}
	for _, credential := range credentialsOf(config, nil) {
		if strings.Contains(strings.Join(bodies, "\n"), credential) {
			t.Errorf("a result holds the credential %q", credential)
		}
	}
}
