package mongodb

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// The examples published with the BSON specification.
func TestBSONMatchesTheSpecificationExamples(t *testing.T) {
	for name, example := range map[string]struct {
		fields  document
		encoded string
	}{
		"string": {document{{"hello", "world"}},
			"\x16\x00\x00\x00\x02hello\x00\x06\x00\x00\x00world\x00\x00"},
		"array": {document{{"BSON", []any{"awesome", 5.05, int32(1986)}}},
			"\x31\x00\x00\x00\x04BSON\x00\x26\x00\x00\x00\x020\x00\x08\x00\x00\x00awesome\x00\x011\x00\x33\x33\x33\x33\x33\x33\x14\x40\x102\x00\xc2\x07\x00\x00\x00\x00"},
		"scalars": {document{{"a", true}, {"b", nil}, {"c", int64(-2)}, {"d", document{}}},
			"\x1f\x00\x00\x00\x08a\x00\x01\x0ab\x00\x12c\x00\xfe\xff\xff\xff\xff\xff\xff\xff\x03d\x00\x05\x00\x00\x00\x00\x00"},
	} {
		if encoded := example.fields.encode(); string(encoded) != example.encoded {
			t.Errorf("%s: encoded as % x", name, encoded)
		}
		decoded, err := decodeDocument([]byte(example.encoded), 0)
		if err != nil || !equal(decoded, example.fields) {
			t.Errorf("%s: decoded as %v, %v", name, decoded, err)
		}
	}
}

// Every type a driver may send is carried through unchanged, including those
// the emulator never reads.
func TestBSONKeepsEveryType(t *testing.T) {
	original := "\x02s\x00\x01\x00\x00\x00\x00" + // empty string
		"\x05b\x00\x03\x00\x00\x00\x80abc" + // binary
		"\x06u\x00" + // undefined
		"\x07o\x00123456789012" + // ObjectId
		"\x09d\x00\x01\x02\x03\x04\x05\x06\x07\x08" + // datetime
		"\x0br\x00^a\x00i\x00" + // regular expression
		"\x0cp\x00\x02\x00\x00\x00n\x00123456789012" + // database pointer
		"\x0dj\x00\x02\x00\x00\x00x\x00" + // JavaScript
		"\x0ey\x00\x02\x00\x00\x00x\x00" + // symbol
		"\x0fw\x00\x0f\x00\x00\x00\x02\x00\x00\x00x\x00\x05\x00\x00\x00\x00" + // code with scope
		"\x11t\x00\x01\x02\x03\x04\x05\x06\x07\x08" + // timestamp
		"\x13e\x00\x01\x02\x03\x04\x05\x06\x07\x08\x01\x02\x03\x04\x05\x06\x07\x08" + // decimal128
		"\xffm\x00\x7fx\x00" // min and max key
	encoded := append(append([]byte{byte(len(original) + 5), 0, 0, 0}, original...), 0)
	decoded, err := decodeDocument(encoded, 0)
	if err != nil || len(decoded) != 14 {
		t.Fatalf("decoded as %v, %v", decoded, err)
	}
	if again := decoded.encode(); !bytes.Equal(again, encoded) {
		t.Fatalf("encoded again as % x", again)
	}
	if value, _ := decoded.get("b"); !equal(value, binData{subtype: 0x80, data: []byte("abc")}) {
		t.Fatalf("unexpected binary %v", value)
	}
}

// Malformed input from a client is an error, never a panic or an overread.
func TestMalformedInputIsRejected(t *testing.T) {
	nested := document{{"a", document{{"b", []any{"c", int32(1), binData{data: []byte("d")}}}}}, {"e", "f"}}
	valid := msg(flagChecksumPresent, document{{"insert", "c"}, {"$db", "d"}}, element{"documents", []any{nested, nested}})
	valid = append(valid, 1, 2, 3, 4)
	if body, err := parseMsg(valid); err != nil || len(body) != 3 {
		t.Fatalf("the valid message parsed as %v, %v", body, err)
	}
	for size := range valid {
		_, _ = parseMsg(valid[:size])
		_, _, _ = parseQuery(valid[:size])
	}
	for index := range valid {
		for _, value := range []byte{0x00, 0x01, 0x03, 0x05, 0x0f, 0x7f, 0x80, 0xff} {
			mutated := bytes.Clone(valid)
			mutated[index] = value
			_, _ = parseMsg(mutated)
			_, _, _ = parseQuery(mutated)
		}
	}
	deep := document{}
	for range maxDepth + 2 {
		deep = document{{"d", deep}}
	}
	if _, err := decodeDocument(deep.encode(), 0); err == nil {
		t.Fatal("a document nested beyond the limit decoded")
	}
}

// The example exchange of RFC 7677, and MongoDB's own SCRAM-SHA-1 example,
// which also covers its username-and-password digest.
func TestSCRAMMatchesPublishedExchanges(t *testing.T) {
	sha256Example := *mechanisms[0]
	sha256Example.iterations = 4096
	for _, example := range []struct {
		mechanism                            *mechanism
		salt, clientNonce, serverNonce       string
		serverFirst, clientFinal, serverLast string
	}{
		{&sha256Example, "W22ZaJ0SNY7soEsUEjb6gQ==", "rOprNGfwEbeRWgbNEkqO", "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
			"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
			"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
			"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="},
		{mechanisms[1], "rQ9ZY3MntBeuP3E1TDVC4w==", "fyko+d2lbbFgONRv9qkxdawL", "Ho+Vgk7qvUOKUwuWLIWg4l/9SraGMHEE",
			"r=fyko+d2lbbFgONRv9qkxdawLHo+Vgk7qvUOKUwuWLIWg4l/9SraGMHEE,s=rQ9ZY3MntBeuP3E1TDVC4w==,i=10000",
			"c=biws,r=fyko+d2lbbFgONRv9qkxdawLHo+Vgk7qvUOKUwuWLIWg4l/9SraGMHEE,p=MC2T8BvbmWRckDw8oWl5IVghwCY=",
			"v=UMWeI25JD1yNYZRMpZ4VHvhZ9e0="},
	} {
		name := example.mechanism.name
		salt, _ := base64.StdEncoding.DecodeString(example.salt)
		account, err := example.mechanism.verifier("user", "pencil", salt)
		if err != nil {
			t.Fatal(err)
		}
		username, binding, bare, valid := clientFirst("n,,n=user,r=" + example.clientNonce)
		if !valid || username != "user" {
			t.Fatalf("%s: the client-first message read as %q, %v", name, username, valid)
		}
		serverFirst, pending := account.challenge(binding, bare, example.serverNonce)
		if serverFirst != example.serverFirst {
			t.Fatalf("%s: server-first message %q", name, serverFirst)
		}
		if serverLast, accepted := pending.prove(example.clientFinal); !accepted || serverLast != example.serverLast {
			t.Fatalf("%s: server-final message %q, accepted %v", name, serverLast, accepted)
		}
		for _, wrong := range []string{
			example.clientFinal[:len(example.clientFinal)-5] + "AAAA=",
			"c=biws,r=" + example.clientNonce + ",p=" + example.clientFinal[len(example.clientFinal)-28:],
			"c=eSws" + example.clientFinal[6:],
			"",
		} {
			if _, accepted := pending.prove(wrong); accepted {
				t.Fatalf("%s: accepted the final message %q", name, wrong)
			}
		}
	}
	for _, message := range []string{"", "n,,", "n,,n=user", "p=tls-unique,,n=user,r=abc", "n,a=admin,n=user,r=abc", "n,,m=ext,n=user,r=abc"} {
		if _, _, _, valid := clientFirst(message); valid {
			t.Fatalf("accepted the client-first message %q", message)
		}
	}
	if username, _, _, _ := clientFirst("y,,n=a=2Cb=3Dc,r=abc"); username != "a,b=c" {
		t.Fatalf("unescaped the username as %q", username)
	}
}
