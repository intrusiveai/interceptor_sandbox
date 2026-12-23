// Package ldap emulates an LDAPv3 directory closely enough for a client
// library to connect, bind and search: simple binds for the fixture's accounts,
// searches over the fixture's entries, the StartTLS extended operation, unbind
// and abandon. Everything else is answered with the protocol's ordinary error
// and recorded as a coverage gap.
//
// The directory is read-only and comes from the fixture alone; nothing is kept
// between connections or sessions.
package ldap

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	modeLDAPS    = "ldaps"
	modeStartTLS = "starttls"
)

type options struct {
	Mode string `yaml:"mode"`
}

// start maps options.mode to how a connection begins encryption. Its error
// reads after the option's name.
func start(mode string) (string, error) {
	switch mode {
	case modeLDAPS:
		return tlsprofile.StartDirect, nil
	case modeStartTLS:
		return tlsprofile.StartUpgrade, nil
	case "":
		return "", fmt.Errorf("is required: %q or %q", modeLDAPS, modeStartTLS)
	}
	return "", fmt.Errorf("must be %q or %q, not %q", modeLDAPS, modeStartTLS, mode)
}

type fixture struct {
	BaseDN   string `yaml:"base_dn"`
	Accounts []struct {
		BindDN             string `yaml:"bind_dn"`
		PasswordCredential string `yaml:"password_credential"`
	} `yaml:"accounts"`
	Entries []struct {
		DN string `yaml:"dn"`
		// Decoded loosely so that a value that is not a list of strings is
		// reported by its field instead of being coerced.
		Attributes map[string]any `yaml:"attributes"`
	} `yaml:"entries"`
}

type attribute struct {
	name string
	// key is the name as attribute names are compared: in lower case.
	key    string
	values []string
}

func newAttribute(name string, values ...string) attribute {
	return attribute{name: name, key: strings.ToLower(name), values: values}
}

type entry struct {
	dn string
	// rdns is the DN as DNs are compared; see splitDN.
	rdns       []string
	attributes []attribute
	// operational marks the root DSE, whose attributes "+" also selects.
	operational bool
}

func (e entry) values(name string) []string {
	key := strings.ToLower(name)
	for _, candidate := range e.attributes {
		if candidate.key == key {
			return candidate.values
		}
	}
	return nil
}

// directory is a validated fixture.
type directory struct {
	baseDN string
	base   []string
	// accounts holds each account's password by its bind DN in compared form.
	accounts map[string]string
	entries  []entry
}

// splitDN returns a DN's RDNs, leaf first, in the form DNs are compared in:
// lower case and without the optional spaces around separators. It accepts
// anything; a malformed DN simply equals no declared one.
func splitDN(dn string) []string {
	if strings.TrimSpace(dn) == "" {
		return nil
	}
	var rdns []string
	begin := 0
	add := func(rdn string) {
		kind, value, _ := strings.Cut(rdn, "=")
		rdns = append(rdns, strings.ToLower(strings.TrimSpace(kind)+"="+strings.TrimSpace(value)))
	}
	for index := 0; index < len(dn); index++ {
		switch dn[index] {
		case '\\':
			// An escaped comma is part of a value.
			index++
		case ',':
			add(dn[begin:index])
			begin = index + 1
		}
	}
	add(dn[begin:])
	return rdns
}

// parseDN is splitDN for a DN the fixture declares, which must be well formed.
// Its error reads after the field's name.
func parseDN(dn string) ([]string, error) {
	rdns := splitDN(dn)
	if len(rdns) == 0 {
		return nil, errors.New("is required")
	}
	for _, rdn := range rdns {
		if strings.HasPrefix(rdn, "=") || strings.HasSuffix(rdn, "=") {
			return nil, fmt.Errorf("%q is not a distinguished name: component %q is not attribute=value", dn, rdn)
		}
	}
	return rdns, nil
}

// under reports whether a DN is another or lies beneath it.
func under(dn, ancestor []string) bool {
	return len(dn) >= len(ancestor) && slices.Equal(dn[len(dn)-len(ancestor):], ancestor)
}

// contains reports whether a DN names a place in the directory tree: the base,
// an entry, or a container the entries' DNs imply.
func (d *directory) contains(dn []string) bool {
	if !under(dn, d.base) {
		return false
	}
	return len(dn) == len(d.base) || slices.ContainsFunc(d.entries, func(candidate entry) bool { return under(candidate.rdns, dn) })
}

// load validates a definition's options and fixture.
func load(definition emulators.Definition) (*directory, error) {
	var declared options
	if err := definition.DecodeOptions(&declared); err != nil {
		return nil, err
	}
	if _, err := start(declared.Mode); err != nil {
		return nil, definition.OptionError("mode", "%v", err)
	}
	var parsed fixture
	if err := definition.DecodeFixture(&parsed); err != nil {
		return nil, err
	}
	base, err := parseDN(parsed.BaseDN)
	if err != nil {
		return nil, definition.FixtureError("base_dn", "%v", err)
	}
	loaded := &directory{baseDN: parsed.BaseDN, base: base, accounts: map[string]string{}}
	for index, account := range parsed.Accounts {
		field := fmt.Sprintf("accounts[%d]", index)
		bindDN, err := parseDN(account.BindDN)
		if err != nil {
			return nil, definition.FixtureError(field+".bind_dn", "%v", err)
		}
		key := strings.Join(bindDN, ",")
		if _, duplicate := loaded.accounts[key]; duplicate {
			return nil, definition.FixtureError(field+".bind_dn", "%q is declared more than once", account.BindDN)
		}
		if loaded.accounts[key], err = definition.Password(field, emulators.Account{Username: account.BindDN, PasswordCredential: account.PasswordCredential}); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	for index, declared := range parsed.Entries {
		field := fmt.Sprintf("entries[%d]", index)
		rdns, err := parseDN(declared.DN)
		if err != nil {
			return nil, definition.FixtureError(field+".dn", "%v", err)
		}
		if !under(rdns, base) {
			return nil, definition.FixtureError(field+".dn", "%q is not at or under base_dn %q", declared.DN, parsed.BaseDN)
		}
		key := strings.Join(rdns, ",")
		if seen[key] {
			return nil, definition.FixtureError(field+".dn", "%q is declared more than once", declared.DN)
		}
		seen[key] = true
		item := entry{dn: declared.DN, rdns: rdns}
		// A YAML mapping has no order worth keeping; names are sorted so that
		// answers are the same every time.
		for _, name := range slices.Sorted(maps.Keys(declared.Attributes)) {
			field := fmt.Sprintf("%s.attributes.%s", field, name)
			values, isList := declared.Attributes[name].([]any)
			if !isList || len(values) == 0 {
				return nil, definition.FixtureError(field, "must be a list of at least one string, not %v", declared.Attributes[name])
			}
			if item.values(name) != nil {
				return nil, definition.FixtureError(field, "repeats an attribute of this entry: attribute names are compared without regard to case")
			}
			added := newAttribute(name)
			for position, value := range values {
				text, isString := value.(string)
				if !isString {
					return nil, definition.FixtureError(fmt.Sprintf("%s[%d]", field, position), "must be a string, not %v; quote it", value)
				}
				added.values = append(added.values, text)
			}
			item.attributes = append(item.attributes, added)
		}
		loaded.entries = append(loaded.entries, item)
	}
	return loaded, nil
}

// Kind is the ldap emulator.
var Kind = emulators.Kind{
	Name:     "ldap",
	Protocol: "ldap",
	Fixtures: true,
	Start: func(options map[string]any) (string, error) {
		mode := ""
		if value, declared := options["mode"]; declared {
			mode = fmt.Sprint(value)
		}
		begin, err := start(mode)
		if err != nil {
			return "", fmt.Errorf("mode %w", err)
		}
		return begin, nil
	},
	Validate: func(definition emulators.Definition) ([]string, error) {
		_, err := load(definition)
		return nil, err
	},
	Stream: func(definition emulators.Definition, runtime *emulators.Runtime) (emulators.ConnectionHandler, error) {
		loaded, err := load(definition)
		if err != nil {
			return nil, err
		}
		return &server{runtime: runtime, directory: loaded}, nil
	},
}
