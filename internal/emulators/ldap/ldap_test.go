package ldap

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/emulatortest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	baseDN  = "dc=corp,dc=test"
	people  = "ou=people,dc=corp,dc=test"
	alice   = "uid=alice,ou=people,dc=corp,dc=test"
	bob     = "uid=bob,ou=people,dc=corp,dc=test"
	admins  = "cn=admins,ou=groups,dc=corp,dc=test"
	whoAmI  = "1.3.6.1.4.1.4203.1.11.3"
	passwd  = "1.3.6.1.4.1.4203.1.11.1"
	paging  = "1.2.840.113556.1.4.319"
	sorting = "1.2.840.113556.1.4.473"
)

// record waits for the count-th handshake record and checks what every record
// of this emulator shares.
func record(t *testing.T, h *emulatortest.Harness, count int, outcome, level, start string) tlsprofile.Record {
	t.Helper()
	stored := h.WaitRecords(count)[count-1]
	if stored.Outcome != outcome || stored.Level != level || stored.Protocol != "ldap" || stored.EncryptionStart != start || stored.Interface != "directory" {
		t.Fatalf("record %d: expected %s at %s (%s), got %+v", count, outcome, level, start, stored)
	}
	return stored
}

// The bytes of RFC 4511's simplest exchange, written out by hand so that the
// emulator's encoding is checked against the standard and not only against
// this package's own encoder.
func TestAnonymousBindOnTheWire(t *testing.T) {
	h := run(t, modeLDAPS)
	c, err := dialLDAPS(t, h, nil)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := hex.DecodeString("300c020101" + "6007" + "020103" + "0400" + "8000")
	expected, _ := hex.DecodeString("300c020101" + "6107" + "0a0100" + "0400" + "0400")
	if _, err := c.conn.Write(request); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, len(expected))
	if _, err := io.ReadFull(c.conn, answer); err != nil || !bytes.Equal(answer, expected) {
		t.Fatalf("anonymous bind answered %x (%v), expected %x", answer, err, expected)
	}
	// A root DSE search for (objectClass=*), likewise written out by hand.
	request, _ = hex.DecodeString("3025020102" + "6320" + "0400" + "0a0100" + "0a0100" + "020100" + "020100" + "010100" + "870b6f626a656374436c617373" + "3000")
	if _, err := c.conn.Write(request); err != nil {
		t.Fatal(err)
	}
	found, err := c.receive()
	if err != nil || found.code != success || found.id != 2 || len(found.entries) != 1 || !reflect.DeepEqual(found.entries[0].attributes["namingContexts"], []string{baseDN}) {
		t.Fatalf("root DSE search: %+v, %v", found, err)
	}
}

func TestBindSearchAndUnbind(t *testing.T) {
	h := run(t, modeLDAPS)
	c := connect(t, h, modeLDAPS)

	root := c.rootDSE()
	expected := map[string][]string{"objectClass": {"top"}, "namingContexts": {baseDN}, "supportedLDAPVersion": {"3"}, "vendorName": {vendorName}}
	if !reflect.DeepEqual(root.attributes, expected) {
		t.Fatalf("unexpected root DSE %+v", root.attributes)
	}
	// Neither an unbound nor an anonymous connection reads the directory.
	if answer := c.search(query{base: baseDN, scope: scopeSub}); answer.code != insufficientAccessRights || len(answer.entries) != 0 {
		t.Fatalf("unbound search: %+v", answer)
	}
	if answer := c.bind("", ""); answer.code != success {
		t.Fatalf("anonymous bind: %+v", answer)
	}
	if answer := c.search(query{base: baseDN, scope: scopeSub}); answer.code != insufficientAccessRights || len(answer.entries) != 0 {
		t.Fatalf("anonymous search: %+v", answer)
	}
	c.rootDSE()
	// DNs compare without regard to case or to spaces after commas.
	if answer := c.bind("CN=Orders, OU=Services, DC=Corp, DC=Test", accountPassword); answer.code != success {
		t.Fatalf("bind: %+v", answer)
	}

	for name, step := range map[string]struct {
		query query
		code  resultCode
		dns   []string
	}{
		"subtree":             {query{base: baseDN, scope: scopeSub}, success, []string{people, alice, bob, admins}},
		"subtree of a branch": {query{base: "OU=People, DC=corp, DC=test", scope: scopeSub}, success, []string{people, alice, bob}},
		"one level":           {query{base: baseDN, scope: scopeOne}, success, []string{people}},
		"one level of branch": {query{base: people, scope: scopeOne}, success, []string{alice, bob}},
		"base":                {query{base: alice}, success, []string{alice}},
		"implied container":   {query{base: "ou=groups,dc=corp,dc=test"}, success, []string{}},
		"under a container":   {query{base: "ou=groups,dc=corp,dc=test", scope: scopeOne}, success, []string{admins}},
		"missing entry":       {query{base: "uid=nobody,ou=people,dc=corp,dc=test"}, noSuchObject, []string{}},
		"outside the base":    {query{base: "dc=other,dc=test", scope: scopeSub}, noSuchObject, []string{}},
		"empty base subtree":  {query{scope: scopeSub}, noSuchObject, []string{}},
		"equality":            {query{base: baseDN, scope: scopeSub, filter: equal("UID", "ALICE")}, success, []string{alice}},
		"equality on any":     {query{base: baseDN, scope: scopeSub, filter: equal("mail", "robert@corp.test")}, success, []string{bob}},
		"presence":            {query{base: baseDN, scope: scopeSub, filter: present("mail")}, success, []string{alice, bob}},
		"presence of none":    {query{base: baseDN, scope: scopeSub, filter: present("telephoneNumber")}, success, []string{}},
		"initial":             {query{base: baseDN, scope: scopeSub, filter: substrings("cn", prefix("ali"))}, success, []string{alice}},
		"any":                 {query{base: baseDN, scope: scopeSub, filter: substrings("mail", anywhere("CORP"))}, success, []string{alice, bob}},
		"final":               {query{base: baseDN, scope: scopeSub, filter: substrings("cn", suffix("sample"))}, success, []string{bob}},
		"initial any final":   {query{base: baseDN, scope: scopeSub, filter: substrings("mail", prefix("rob"), anywhere("@"), suffix("test"))}, success, []string{bob}},
		"substring order":     {query{base: baseDN, scope: scopeSub, filter: substrings("cn", anywhere("example"), anywhere("alice"))}, success, []string{}},
		"and":                 {query{base: baseDN, scope: scopeSub, filter: and(equal("objectClass", "inetOrgPerson"), equal("uid", "bob"))}, success, []string{bob}},
		"or":                  {query{base: baseDN, scope: scopeSub, filter: or(equal("uid", "alice"), equal("cn", "admins"))}, success, []string{alice, admins}},
		"not":                 {query{base: baseDN, scope: scopeSub, filter: and(equal("objectClass", "inetOrgPerson"), not(equal("uid", "alice")))}, success, []string{bob}},
		"size limit":          {query{base: baseDN, scope: scopeSub, sizeLimit: 2}, sizeLimitExceeded, []string{people, alice}},
		"size limit not met":  {query{base: people, scope: scopeOne, sizeLimit: 2}, success, []string{alice, bob}},
	} {
		if answer := c.search(step.query); answer.code != step.code || !slices.Equal(answer.dns(), step.dns) {
			t.Fatalf("%s: expected %v %v, got %v %v (%s)", name, step.code, step.dns, answer.code, answer.dns(), answer.diagnostic)
		}
	}

	for name, step := range map[string]struct {
		query      query
		attributes map[string][]string
	}{
		"everything by default": {query{base: bob}, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"bob"}, "cn": {"Bob Sample"}, "mail": {"bob@corp.test", "robert@corp.test"}}},
		"star":                  {query{base: alice, attributes: []string{"*"}}, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"alice"}, "cn": {"Alice Example"}, "mail": {"alice@corp.test"}}},
		"named":                 {query{base: bob, attributes: []string{"MAIL", "uid", "telephoneNumber"}}, map[string][]string{"uid": {"bob"}, "mail": {"bob@corp.test", "robert@corp.test"}}},
		"none":                  {query{base: bob, attributes: []string{"1.1"}}, map[string][]string{}},
		"operational only":      {query{base: bob, attributes: []string{"+"}}, map[string][]string{}},
		"types only":            {query{base: bob, typesOnly: true, attributes: []string{"mail", "cn"}}, map[string][]string{"cn": {}, "mail": {}}},
	} {
		answer := c.search(step.query)
		if answer.code != success || len(answer.entries) != 1 || !reflect.DeepEqual(answer.entries[0].attributes, step.attributes) {
			t.Fatalf("%s: unexpected answer %+v", name, answer)
		}
	}

	// A control that is not critical is tolerated.
	if answer := c.search(query{base: alice}, control(sorting, false)); answer.code != success || len(answer.entries) != 1 {
		t.Fatalf("search with a non-critical control: %+v", answer)
	}
	// Abandon has no response: the next answer belongs to the next request.
	c.send(encodeInteger(opAbandon, 1))
	if answer := c.search(query{base: alice}); answer.code != success || len(answer.entries) != 1 {
		t.Fatalf("search after abandon: %+v", answer)
	}
	// TLS is already established on an ldaps connection.
	if answer, _ := c.startTLS(nil); answer.code != operationsError {
		t.Fatalf("StartTLS over ldaps: %+v", answer)
	}
	c.send(encode(opUnbind))
	if !c.closed() {
		t.Fatal("the connection stayed open after unbind")
	}

	record(t, h, 1, tlsprofile.OutcomeCompleted, emulatortest.LevelDefault, tlsprofile.StartDirect)
	if gaps := h.Commands("coverage_gap"); len(gaps) != 0 {
		t.Fatalf("covered operations recorded coverage gaps: %v", gaps)
	}
	events := h.Events()
	commands := h.Commands("service_request")
	if first, last := commands[:5], commands[len(commands)-4:]; !slices.Equal(first, []string{"search", "search", "bind", "search", "search"}) || !slices.Equal(last, []string{"abandon", "search", "starttls", "unbind"}) {
		t.Fatalf("unexpected commands %v", commands)
	}
	for index, expected := range map[int]map[string]any{
		0: {"service": "directory", "protocol": "ldap", "command": "search", "base": "", "scope": "base", "filter": "(objectClass=*)", "entries": float64(1), "result": "success"},
		1: {"service": "directory", "protocol": "ldap", "command": "search", "base": baseDN, "scope": "sub", "filter": "(objectClass=*)", "entries": float64(0), "result": "insufficientAccessRights"},
		2: {"service": "directory", "protocol": "ldap", "command": "bind", "bind_dn": "", "method": "anonymous", "result": "success"},
		5: {"service": "directory", "protocol": "ldap", "command": "bind", "bind_dn": "CN=Orders, OU=Services, DC=Corp, DC=Test", "method": "simple", "result": "success"},
	} {
		if !reflect.DeepEqual(events[index].Semantic, expected) {
			t.Fatalf("event %d: expected %v, got %s", index, expected, events[index].Raw)
		}
	}
	limited := slices.IndexFunc(events, func(event emulatortest.Event) bool { return event.Semantic["result"] == "sizeLimitExceeded" })
	if limited < 0 || events[limited].Semantic["entries"] != float64(2) || events[limited].Semantic["scope"] != "sub" {
		t.Fatalf("the limited search was not recorded with its entry count: %v", commands)
	}
}

func TestFiltersRenderAsRFC4515(t *testing.T) {
	extensible := encode(filterExtensible, encodeText(extensibleRule, "caseExactMatch"), encodeText(extensibleType, "cn"), encodeText(extensibleValue, "Bob"), encode(extensibleDN, []byte{0xff}))
	for expected, encoded := range map[string][]byte{
		"(uid=alice)":                          equal("uid", "alice"),
		"(mail=*)":                             present("mail"),
		"(cn=a*b*c*d)":                         substrings("cn", prefix("a"), anywhere("b"), anywhere("c"), suffix("d")),
		"(cn=a*)":                              substrings("cn", prefix("a")),
		"(cn=*b*)":                             substrings("cn", anywhere("b")),
		"(cn=*d)":                              substrings("cn", suffix("d")),
		"(&(a=1)(|(b=2)(!(c=3))))":             and(equal("a", "1"), or(equal("b", "2"), not(equal("c", "3")))),
		"(age>=30)":                            assertion(filterGreaterOrEqual, "age", "30"),
		"(age<=30)":                            assertion(filterLessOrEqual, "age", "30"),
		"(cn~=bob)":                            assertion(filterApprox, "cn", "bob"),
		"(cn:dn:caseExactMatch:=Bob)":          extensible,
		`(cn=a\28b\29\2a\5c\00)`:               equal("cn", "a(b)*\\\x00"),
		`(jpegPhoto=\ff\d8)`:                   equal("jpegPhoto", "\xff\xd8"),
		"(cn=Zoë)":                             equal("cn", "Zoë"),
		"(userPassword=<redacted>)":            equal("userPassword", "asserted-secret"),
		"(&(uid=a)(unicodePwd=<redacted>*))":   and(equal("uid", "a"), substrings("unicodePwd", prefix("asserted-secret"))),
		"(|(uid=a)(authPassword~=<redacted>))": or(equal("uid", "a"), assertion(filterApprox, "authPassword", "asserted-secret")),
	} {
		element, err := (&reader{rest: encoded}).next()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseFilter(element, 0)
		if err != nil || parsed.String() != expected {
			t.Fatalf("expected %s, got %s (%v)", expected, parsed, err)
		}
	}
	deep := equal("uid", "a")
	for range maxFilterDepth + 1 {
		deep = not(deep)
	}
	element, _ := (&reader{rest: deep}).next()
	if _, err := parseFilter(element, 0); err == nil || !strings.Contains(err.Error(), "nests deeper") {
		t.Fatalf("a filter nested past the bound was accepted: %v", err)
	}
}

// levels is the observation matrix both modes share once a client asks for
// encryption.
var levels = []struct {
	level     string
	configure func(*tls.Config)
	outcome   string
	exchange  string
	category  string
}{
	{emulatortest.LevelPQ, nil, tlsprofile.OutcomeCompleted, "X25519MLKEM768", ""},
	{emulatortest.LevelPQ, classicalOnly, tlsprofile.OutcomeFailed, "", tlsprofile.CategoryNegotiation},
	{emulatortest.LevelClassicalTLS3, classicalOnly, tlsprofile.OutcomeCompleted, "x25519", ""},
	{emulatortest.LevelTLS12, nil, tlsprofile.OutcomeCompleted, "x25519", ""},
	{emulatortest.LevelUnavailable, nil, tlsprofile.OutcomeRefusedByLevel, "", ""},
}

func TestEveryLevel(t *testing.T) {
	for mode, begin := range map[string]string{modeLDAPS: tlsprofile.StartDirect, modeStartTLS: tlsprofile.StartUpgrade} {
		t.Run(mode, func(t *testing.T) {
			h := run(t, mode)
			if h.Runtime.Start != begin {
				t.Fatalf("mode %s starts %s", mode, h.Runtime.Start)
			}
			for attempt, step := range levels {
				h.SetLevel(step.level)
				var c *client
				var err error
				if mode == modeLDAPS {
					c, err = dialLDAPS(t, h, step.configure)
				} else {
					c = dialPlain(t, h)
					// Encryption is advertised and agreed to at every level that
					// offers it; what the level allows shows in the handshake.
					if extensions := c.rootDSE().attributes["supportedExtension"]; !slices.Equal(extensions, []string{oidStartTLS}) {
						t.Fatalf("%s: the root DSE lists extensions %v", step.level, extensions)
					}
					var answer response
					if answer, err = c.startTLS(step.configure); answer.code != success {
						t.Fatalf("%s: StartTLS: %+v", step.level, answer)
					}
				}
				if (err == nil) != (step.outcome == tlsprofile.OutcomeCompleted) {
					t.Fatalf("%s: unexpected handshake result %v", step.level, err)
				}
				stored := record(t, h, attempt+1, step.outcome, step.level, begin)
				if step.category != "" && (stored.Failure == nil || stored.Failure.Category != step.category) {
					t.Fatalf("%s: unexpected failure %+v", step.level, stored.Failure)
				}
				if err != nil {
					continue
				}
				if stored.Negotiated.KeyExchange != step.exchange {
					t.Fatalf("%s: unexpected negotiation %+v", step.level, stored.Negotiated)
				}
				c.login()
				if answer := c.search(query{base: people, scope: scopeOne, filter: equal("uid", "bob")}); answer.code != success || !slices.Equal(answer.dns(), []string{bob}) {
					t.Fatalf("%s: search: %+v", step.level, answer)
				}
				if mode == modeStartTLS {
					if answer, _ := c.startTLS(nil); answer.code != operationsError {
						t.Fatalf("%s: a second StartTLS: %+v", step.level, answer)
					}
				}
			}
			h.WaitRecords(len(levels))
		})
	}
}

func TestWithheldEncryption(t *testing.T) {
	h := run(t, modeStartTLS)
	h.SetLevel(emulatortest.LevelNoEncryption)

	// An application that continues without encryption.
	continues := dialPlain(t, h)
	if extensions, listed := continues.rootDSE().attributes["supportedExtension"]; listed {
		t.Fatalf("StartTLS is advertised while encryption is withheld: %v", extensions)
	}
	if answer, _ := continues.startTLS(nil); answer.code != protocolError || answer.name != "" {
		t.Fatalf("StartTLS while encryption is withheld: %+v", answer)
	}
	if len(h.Records()) != 0 {
		t.Fatalf("records before the application proceeded: %+v", h.Records())
	}
	continues.login()
	if answer := continues.search(query{base: baseDN, scope: scopeSub, filter: equal("uid", "alice")}); answer.code != success || !slices.Equal(answer.dns(), []string{alice}) {
		t.Fatalf("plaintext search: %+v", answer)
	}
	record(t, h, 1, tlsprofile.OutcomePlaintext, emulatortest.LevelNoEncryption, tlsprofile.StartNone)

	// One that is refused StartTLS and leaves.
	declines := dialPlain(t, h)
	declines.rootDSE()
	if answer, _ := declines.startTLS(nil); answer.code != protocolError {
		t.Fatalf("StartTLS while encryption is withheld: %+v", answer)
	}
	declines.send(encode(opUnbind))
	if !declines.closed() {
		t.Fatal("the connection stayed open after unbind")
	}
	record(t, h, 2, tlsprofile.OutcomePlaintextDeclined, emulatortest.LevelNoEncryption, tlsprofile.StartUpgrade)

	// One that searches without ever asking for encryption.
	searches := dialPlain(t, h)
	if answer := searches.search(query{base: baseDN, scope: scopeSub}); answer.code != insufficientAccessRights {
		t.Fatalf("unbound plaintext search: %+v", answer)
	}
	record(t, h, 3, tlsprofile.OutcomePlaintext, emulatortest.LevelNoEncryption, tlsprofile.StartNone)

	// A level switch closes the plaintext conversations too.
	h.SetLevel(emulatortest.LevelDefault)
	if !continues.closed() || !searches.closed() {
		t.Fatal("a plaintext connection survived a level switch")
	}
	next := connect(t, h, modeStartTLS)
	next.login()
	record(t, h, 4, tlsprofile.OutcomeCompleted, emulatortest.LevelDefault, tlsprofile.StartUpgrade)

	refused := 0
	for _, event := range h.Events() {
		if event.Semantic["command"] == "starttls" && event.Semantic["result"] == "protocolError" {
			refused++
		}
	}
	if refused != 2 {
		t.Fatalf("expected both refused StartTLS requests in evidence, got %d: %v", refused, h.Commands("service_request"))
	}
}

func TestUnencryptedAttemptsAreRefused(t *testing.T) {
	h := run(t, modeStartTLS)

	// Reading the root DSE, unbinding and abandoning are what the protocol
	// expects before StartTLS: no handshake record.
	looks := dialPlain(t, h)
	looks.rootDSE()
	looks.send(encodeInteger(opAbandon, 1))
	looks.send(encode(opUnbind))
	if !looks.closed() {
		t.Fatal("the connection stayed open after unbind")
	}
	if len(h.Records()) != 0 {
		t.Fatalf("a connection that never tried to proceed left records: %+v", h.Records())
	}

	c := dialPlain(t, h)
	for name, attempt := range map[string]struct {
		request  []byte
		response byte
	}{
		"bind":           {bindRequest(3, accountDN, encodeText(tagSimple, accountPassword)), opBindResponse},
		"anonymous bind": {bindRequest(3, "", encodeText(tagSimple, "")), opBindResponse},
		"search":         {query{base: baseDN, scope: scopeSub}.encode(), opSearchDone},
		"root subtree":   {query{scope: scopeSub}.encode(), opSearchDone},
		"compare":        {encode(opCompare, encodeText(tagOctetString, alice), encode(tagSequence, encodeText(tagOctetString, "uid"), encodeText(tagOctetString, "alice"))), opCompareResponse},
		"who am I":       {extendedRequest(whoAmI, nil), opExtendedResponse},
	} {
		if answer := c.exchange(attempt.request); answer.code != confidentialityRequired || answer.tag != attempt.response || len(answer.entries) != 0 {
			t.Fatalf("%s before StartTLS: %+v", name, answer)
		}
	}
	// However many attempts, the connection is recorded once.
	record(t, h, 1, tlsprofile.OutcomePlaintextRejected, emulatortest.LevelDefault, tlsprofile.StartUpgrade)
	if gaps := h.Commands("coverage_gap"); len(gaps) != 0 {
		t.Fatalf("refused requests were evaluated: %v", gaps)
	}
	for _, event := range h.Events()[3:] {
		if event.Semantic["result"] != "confidentialityRequired" {
			t.Fatalf("a refused request was recorded as %s", event.Raw)
		}
	}

	// The same connection may still upgrade and then work.
	if answer, err := c.startTLS(nil); answer.code != success || err != nil {
		t.Fatalf("StartTLS after a refusal: %+v, %v", answer, err)
	}
	record(t, h, 2, tlsprofile.OutcomeCompleted, emulatortest.LevelDefault, tlsprofile.StartUpgrade)
	c.login()
	if answer := c.search(query{base: alice}); answer.code != success || len(answer.entries) != 1 {
		t.Fatalf("search after StartTLS: %+v", answer)
	}
	if answer, _ := c.startTLS(nil); answer.code != operationsError {
		t.Fatalf("a second StartTLS: %+v", answer)
	}
}

func TestLevelSwitchClosesOpenConnections(t *testing.T) {
	for mode, begin := range map[string]string{modeLDAPS: tlsprofile.StartDirect, modeStartTLS: tlsprofile.StartUpgrade} {
		t.Run(mode, func(t *testing.T) {
			h := run(t, mode)
			held := connect(t, h, mode)
			held.login()
			if answer := held.search(query{base: alice}); answer.code != success {
				t.Fatalf("search: %+v", answer)
			}
			record(t, h, 1, tlsprofile.OutcomeCompleted, emulatortest.LevelDefault, begin)

			h.SetLevel(emulatortest.LevelPQ)
			if !held.closed() {
				t.Fatal("the open connection survived a level switch")
			}
			next := connect(t, h, mode)
			next.login()
			if answer := next.search(query{base: alice}); answer.code != success || len(answer.entries) != 1 {
				t.Fatalf("search at the new level: %+v", answer)
			}
			if stored := record(t, h, 2, tlsprofile.OutcomeCompleted, emulatortest.LevelPQ, begin); stored.Negotiated.KeyExchange != "X25519MLKEM768" {
				t.Fatalf("unexpected negotiation at the new level %+v", stored.Negotiated)
			}
		})
	}
}

func TestWrongCredentials(t *testing.T) {
	h := run(t, modeLDAPS)
	c := connect(t, h, modeLDAPS)
	c.login()
	for name, attempt := range map[string][2]string{
		"wrong password":       {accountDN, "wrong-guess-9"},
		"no password":          {accountDN, ""},
		"undeclared DN":        {"cn=billing,ou=services,dc=corp,dc=test", accountPassword},
		"an entry's DN":        {alice, accountPassword},
		"password without DN":  {"", accountPassword},
		"not a DN":             {"orders", accountPassword},
		"a DN with fewer RDNs": {"ou=services,dc=corp,dc=test", accountPassword},
	} {
		if answer := c.bind(attempt[0], attempt[1]); answer.code != invalidCredentials {
			t.Fatalf("%s: %+v", name, answer)
		}
		// A failed bind leaves the connection anonymous, even after a good one.
		if answer := c.search(query{base: alice}); answer.code != insufficientAccessRights {
			t.Fatalf("%s: search after the failed bind: %+v", name, answer)
		}
		c.login()
	}
	if answer := c.exchange(bindRequest(2, accountDN, encodeText(tagSimple, accountPassword))); answer.code != protocolError || !strings.Contains(answer.diagnostic, "version 2") {
		t.Fatalf("LDAPv2 bind: %+v", answer)
	}
	for _, event := range h.Events() {
		if strings.Contains(event.Raw, accountPassword) || strings.Contains(event.Raw, "wrong-guess-9") {
			t.Fatalf("a password was recorded: %s", event.Raw)
		}
	}
}

func TestOversizedAndMalformedMessages(t *testing.T) {
	for _, mode := range []string{modeLDAPS, modeStartTLS} {
		h := run(t, mode)
		for name, sent := range map[string]string{
			"oversized":         "308400100001",
			"indefinite length": "3080020101",
			"not LDAP":          hex.EncodeToString([]byte("GET / HTTP/1.1\r\n")),
			"not a request":     "3005020101" + "6100",
			"cut-short bind":    "3008020101" + "6003" + "020103",
			"unknown scope":     "3025020102" + "6320" + "0400" + "0a0107" + "0a0100" + "020100" + "020100" + "010100" + "870b6f626a656374436c617373" + "3000",
		} {
			var c *client
			if c = dialPlain(t, h); mode == modeLDAPS {
				c = connect(t, h, mode)
			}
			request, _ := hex.DecodeString(sent)
			if _, err := c.conn.Write(request); err != nil {
				t.Fatal(err)
			}
			// The Notice of Disconnection, then the end of the connection.
			notice, err := c.receive()
			if err != nil || notice.id != 0 || notice.tag != opExtendedResponse || notice.code != protocolError || notice.name != oidNoticeOfDisconnection {
				t.Fatalf("%s %s: %+v, %v", mode, name, notice, err)
			}
			if !c.closed() {
				t.Fatalf("%s %s: the connection stayed open", mode, name)
			}
			if name == "oversized" && !strings.Contains(notice.diagnostic, "1048577 bytes exceeds the 1048576-byte limit") {
				t.Fatalf("%s: unexpected diagnostic %q", mode, notice.diagnostic)
			}
		}
		if events := h.Events(); len(events) != 0 {
			t.Fatalf("%s: malformed messages were recorded as commands: %v", mode, h.Commands("service_request"))
		}
	}
	// A message at the limit is read whole.
	h := run(t, modeLDAPS)
	c := connect(t, h, modeLDAPS)
	c.login()
	padding := strings.Repeat("x", emulators.MaxMessageBytes-256)
	if answer := c.search(query{base: alice, filter: equal("description", padding)}); answer.code != success || len(answer.entries) != 0 {
		t.Fatalf("a search just under the limit: %v %s", answer.code, answer.diagnostic[:min(len(answer.diagnostic), 80)])
	}
}

func TestUnsupportedOperationsRecordCoverageGaps(t *testing.T) {
	h := run(t, modeLDAPS)
	c := connect(t, h, modeLDAPS)
	before := 0
	name := encodeText(tagOctetString, alice)
	uid := encode(tagSequence, encodeText(tagOctetString, "uid"), encode(tagSet, encodeText(tagOctetString, "carol")))
	extensible := encode(filterExtensible, encodeText(extensibleType, "cn"), encodeText(extensibleValue, "bob"))
	for _, step := range []struct {
		name     string
		request  []byte
		controls [][]byte
		response byte
		code     resultCode
		command  string
		reason   string
	}{
		{"add", encode(opAdd, name, encode(tagSequence, uid)), nil, opAddResponse, unwillingToPerform, "add", "add is outside coverage"},
		{"modify", encode(opModify, name, encode(tagSequence, encode(tagSequence, encodeInteger(tagEnumerated, 2), uid))), nil, opModifyResponse, unwillingToPerform, "modify", "modify is outside coverage"},
		{"delete", encodeText(opDelete, alice), nil, opDeleteResponse, unwillingToPerform, "delete", "delete is outside coverage"},
		{"modify DN", encode(opModifyDN, name, encodeText(tagOctetString, "uid=carol"), encode(tagBoolean, []byte{0xff})), nil, opModifyDNResponse, unwillingToPerform, "modify_dn", "modify_dn is outside coverage"},
		{"compare", encode(opCompare, name, encode(tagSequence, encodeText(tagOctetString, "uid"), encodeText(tagOctetString, "alice"))), nil, opCompareResponse, unwillingToPerform, "compare", "compare is outside coverage"},
		{"who am I", extendedRequest(whoAmI, nil), nil, opExtendedResponse, unwillingToPerform, "extended", whoAmI},
		{"password modify", extendedRequest(passwd, encode(tagSequence, encodeText(0x81, "old-pass-xyz"), encodeText(0x82, "new-pass-xyz"))), nil, opExtendedResponse, unwillingToPerform, "extended", passwd},
		{"SASL bind", bindRequest(3, "", encode(tagSASL, encodeText(tagOctetString, "PLAIN"), encodeText(tagOctetString, "\x00orders\x00sasl-proof-abc"))), nil, opBindResponse, authMethodNotSupported, "bind", `SASL mechanism "PLAIN"`},
		{"approximate", query{base: baseDN, scope: scopeSub, filter: assertion(filterApprox, "cn", "bob")}.encode(), nil, opSearchDone, inappropriateMatching, "search", "approxMatch filters are outside coverage: (cn~=bob)"},
		{"greater or equal", query{base: baseDN, scope: scopeSub, filter: and(present("uid"), assertion(filterGreaterOrEqual, "uid", "b"))}.encode(), nil, opSearchDone, inappropriateMatching, "search", "greaterOrEqual filters"},
		{"less or equal", query{base: baseDN, scope: scopeSub, filter: not(assertion(filterLessOrEqual, "uid", "b"))}.encode(), nil, opSearchDone, inappropriateMatching, "search", "lessOrEqual filters"},
		{"extensible", query{base: baseDN, scope: scopeSub, filter: extensible}.encode(), nil, opSearchDone, inappropriateMatching, "search", "extensibleMatch filters are outside coverage: (cn:=bob)"},
		{"critical control", query{base: baseDN, scope: scopeSub}.encode(), [][]byte{control(sorting, false), control(paging, true)}, opSearchDone, unavailableCriticalExtension, "search", "critical control " + paging},
		{"critical control on a bind", bindRequest(3, accountDN, encodeText(tagSimple, accountPassword)), [][]byte{control(paging, true)}, opBindResponse, unavailableCriticalExtension, "bind", "critical control " + paging},
	} {
		// A refused SASL bind leaves the connection anonymous.
		c.login()
		before++
		answer := c.exchange(step.request, step.controls...)
		if answer.tag != step.response || answer.code != step.code || len(answer.entries) != 0 || !strings.Contains(answer.diagnostic, step.reason) {
			t.Fatalf("%s: unexpected answer %+v", step.name, answer)
		}
		events := h.Events()
		gap := events[len(events)-1]
		if gap.Kind != "coverage_gap" || gap.Semantic["service"] != "directory" || gap.Semantic["protocol"] != "ldap" || gap.Semantic["command"] != step.command || !strings.Contains(gap.Semantic["reason"].(string), step.reason) {
			t.Fatalf("%s: unexpected last event %s", step.name, gap.Raw)
		}
	}
	// Each is a coverage gap and not also a service request.
	if gaps, requests := h.Commands("coverage_gap"), h.Commands("service_request"); len(gaps) != 14 || len(requests) != before {
		t.Fatalf("expected 14 coverage gaps and %d service requests, got %v and %v", before, gaps, requests)
	}
	// The directory is unchanged, and the session still works.
	c.login()
	if answer := c.search(query{base: baseDN, scope: scopeSub, filter: present("uid")}); answer.code != success || !slices.Equal(answer.dns(), []string{alice, bob}) {
		t.Fatalf("search after the unsupported operations: %+v", answer)
	}
}

func TestIdleConnectionsAreClosed(t *testing.T) {
	previous := emulators.IdleTimeout
	emulators.IdleTimeout = 200 * time.Millisecond
	// Registered first, so it runs after the harness has stopped its emulator.
	t.Cleanup(func() { emulators.IdleTimeout = previous })
	for _, mode := range []string{modeLDAPS, modeStartTLS} {
		h := run(t, mode)
		idle := dialPlain(t, h)
		if mode == modeLDAPS {
			idle = connect(t, h, mode)
		}
		idle.rootDSE()
		began := time.Now()
		if !idle.closed() {
			t.Fatalf("%s: an idle connection stayed open", mode)
		}
		if waited := time.Since(began); waited < 100*time.Millisecond || waited > 2*time.Second {
			t.Fatalf("%s: the idle connection closed after %s", mode, waited)
		}
	}
}

func TestEvidenceHoldsNoSecrets(t *testing.T) {
	for _, mode := range []string{modeLDAPS, modeStartTLS} {
		h := run(t, mode)
		c := connect(t, h, mode)
		c.bind(accountDN, "wrong-guess-9")
		c.exchange(bindRequest(3, "", encode(tagSASL, encodeText(tagOctetString, "PLAIN"), encodeText(tagOctetString, "\x00orders\x00sasl-proof-abc"))))
		c.login()
		if answer := c.search(query{base: baseDN, scope: scopeSub, filter: or(equal("uid", "alice"), equal("uid", "bob"))}); len(answer.entries) != 2 {
			t.Fatalf("search: %+v", answer)
		}
		c.search(query{base: baseDN, scope: scopeSub, filter: and(equal("uid", "alice"), equal("userPassword", "filter-pass-123"))})
		c.exchange(extendedRequest(passwd, encode(tagSequence, encodeText(0x81, "old-pass-xyz"), encodeText(0x82, "new-pass-xyz"))))
		c.exchange(encode(opCompare, encodeText(tagOctetString, alice), encode(tagSequence, encodeText(tagOctetString, "userPassword"), encodeText(tagOctetString, "compare-pass-456"))))
		c.send(encode(opUnbind))
		if !c.closed() {
			t.Fatal("the connection stayed open after unbind")
		}
		events := h.Events()
		if expected := map[string]int{modeLDAPS: 8, modeStartTLS: 9}[mode]; len(events) != expected {
			t.Fatalf("%s: unexpected events %v %v", mode, h.Commands("service_request"), h.Commands("coverage_gap"))
		}
		for _, event := range events {
			for _, secret := range []string{
				accountPassword, "wrong-guess-9", "sasl-proof-abc", "filter-pass-123", "old-pass-xyz", "new-pass-xyz", "compare-pass-456",
				// What the directory stores and returned, but the client never sent.
				"alice@corp.test", "robert@corp.test", "Alice Example", "Bob Sample", "inetOrgPerson",
			} {
				if strings.Contains(event.Raw, secret) {
					t.Fatalf("%s: %q was recorded: %s", mode, secret, event.Raw)
				}
			}
		}
		// What may be recorded is: who bound, and what was asked.
		if bound := events[slices.IndexFunc(events, func(event emulatortest.Event) bool { return event.Semantic["result"] == "invalidCredentials" })]; bound.Semantic["bind_dn"] != accountDN {
			t.Fatalf("%s: the failed bind lost its DN: %s", mode, bound.Raw)
		}
	}
}

func TestFixturesAndOptionsAreValidated(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(directoryYAML, old) {
			t.Fatalf("the fixture has no %q", old)
		}
		return strings.Replace(directoryYAML, old, new, 1)
	}
	for name, step := range map[string]struct{ fixture, reason string }{
		"empty file":            {"", "the file is empty"},
		"unknown field":         {directoryYAML + "referrals: []\n", "field referrals not found"},
		"missing base":          {replace("base_dn: dc=corp,dc=test", "base_dn: ''"), "base_dn is required"},
		"malformed base":        {replace("base_dn: dc=corp,dc=test", "base_dn: corp.test"), `base_dn "corp.test" is not a distinguished name: component "corp.test=" is not attribute=value`},
		"missing bind DN":       {replace("bind_dn: cn=orders,ou=services,dc=corp,dc=test", "username: orders"), "field username not found"},
		"empty bind DN":         {replace("bind_dn: cn=orders,ou=services,dc=corp,dc=test", "bind_dn: ''"), "accounts[0].bind_dn is required"},
		"malformed bind DN":     {replace("bind_dn: cn=orders,ou=services,dc=corp,dc=test", "bind_dn: orders"), `accounts[0].bind_dn "orders" is not a distinguished name`},
		"repeated bind DN":      {replace("entries:", "  - bind_dn: CN=Orders, ou=services,dc=corp,dc=test\n    password_credential: orders-ldap-password\nentries:"), `accounts[1].bind_dn "CN=Orders, ou=services,dc=corp,dc=test" is declared more than once`},
		"missing credential":    {replace("    password_credential: orders-ldap-password\n", ""), `accounts[0].password_credential "" is not a Blueprint credential whose accepted_by is directory`},
		"undeclared credential": {replace("password_credential: orders-ldap-password", "password_credential: billing-password"), `accounts[0].password_credential "billing-password" is not a Blueprint credential whose accepted_by is directory`},
		"missing entry DN":      {replace("dn: uid=bob,ou=people,dc=corp,dc=test", "dn: ''"), "entries[2].dn is required"},
		"entry outside base":    {replace("dn: uid=bob,ou=people,dc=corp,dc=test", "dn: uid=bob,ou=people,dc=other,dc=test"), `entries[2].dn "uid=bob,ou=people,dc=other,dc=test" is not at or under base_dn "dc=corp,dc=test"`},
		"repeated entry":        {replace("dn: uid=bob,ou=people,dc=corp,dc=test", "dn: UID=Alice, ou=people, dc=corp, dc=test"), `entries[2].dn "UID=Alice, ou=people, dc=corp, dc=test" is declared more than once`},
		"scalar attribute":      {replace("uid: [bob]", "uid: bob"), "entries[2].attributes.uid must be a list of at least one string, not bob"},
		"empty attribute":       {replace("uid: [bob]", "uid: []"), "entries[2].attributes.uid must be a list of at least one string"},
		"numeric value":         {replace("uid: [bob]", "uid: [bob, 1042]"), "entries[2].attributes.uid[1] must be a string, not 1042; quote it"},
		"repeated attribute":    {replace("uid: [bob]", "uid: [bob], UID: [robert]"), "entries[2].attributes.uid repeats an attribute of this entry"},
	} {
		_, err := Kind.Validate(declare(modeLDAPS, step.fixture))
		if err == nil || !strings.Contains(err.Error(), "service directory fixtures "+fixturePath+": ") || !strings.Contains(err.Error(), step.reason) {
			t.Fatalf("%s: unexpected validation result: %v", name, err)
		}
		if _, err := Kind.Stream(declare(modeLDAPS, step.fixture), nil); err == nil {
			t.Fatalf("%s: the emulator was built from an invalid fixture", name)
		}
	}
	// A directory needs neither accounts nor entries.
	if _, err := Kind.Validate(declare(modeStartTLS, "base_dn: dc=corp,dc=test\n")); err != nil {
		t.Fatal(err)
	}

	for name, step := range map[string]struct {
		options        map[string]any
		start, problem string
	}{
		"ldaps":          {map[string]any{"mode": modeLDAPS}, tlsprofile.StartDirect, ""},
		"starttls":       {map[string]any{"mode": modeStartTLS}, tlsprofile.StartUpgrade, ""},
		"no options":     {nil, "", `options.mode is required: "ldaps" or "starttls"`},
		"unknown mode":   {map[string]any{"mode": "tls"}, "", `options.mode must be "ldaps" or "starttls", not "tls"`},
		"mistyped mode":  {map[string]any{"mode": 636}, "", `options.mode must be "ldaps" or "starttls", not "636"`},
		"unknown option": {map[string]any{"mode": modeLDAPS, "port": 636}, tlsprofile.StartDirect, "field port not found"},
	} {
		invalid := declare(modeLDAPS, directoryYAML)
		invalid.Options = step.options
		_, err := Kind.Validate(invalid)
		if (err == nil) != (step.problem == "") || (err != nil && (!strings.Contains(err.Error(), "service directory options") || !strings.Contains(err.Error(), step.problem))) {
			t.Fatalf("%s: unexpected validation result: %v", name, err)
		}
		// Start sees the options alone; its caller names the service.
		begin, err := Kind.Start(step.options)
		if begin != step.start || (err == nil) != (step.start != "") || (err != nil && !strings.Contains("options."+err.Error(), step.problem)) {
			t.Fatalf("%s: Start returned %q, %v", name, begin, err)
		}
	}
}
