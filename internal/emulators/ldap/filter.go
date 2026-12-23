package ldap

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Filter choices (RFC 4511 section 4.5.1), by BER tag.
const (
	filterAnd            byte = 0xa0
	filterOr             byte = 0xa1
	filterNot            byte = 0xa2
	filterEquality       byte = 0xa3
	filterSubstrings     byte = 0xa4
	filterGreaterOrEqual byte = 0xa5
	filterLessOrEqual    byte = 0xa6
	filterPresent        byte = 0x87
	filterApprox         byte = 0xa8
	filterExtensible     byte = 0xa9

	substringInitial byte = 0x80
	substringAny     byte = 0x81
	substringFinal   byte = 0x82

	extensibleRule  byte = 0x81
	extensibleType  byte = 0x82
	extensibleValue byte = 0x83
	extensibleDN    byte = 0x84
)

// A filter nests no deeper than this, which no real query approaches.
const maxFilterDepth = 64

// uncoveredFilters are the choices the emulator parses, so that it can name
// them, but does not evaluate.
var uncoveredFilters = map[byte]string{
	filterGreaterOrEqual: "greaterOrEqual",
	filterLessOrEqual:    "lessOrEqual",
	filterApprox:         "approxMatch",
	filterExtensible:     "extensibleMatch",
}

// passwordAttributes hold secrets, so a value asserted against one is never
// rendered into evidence.
var passwordAttributes = []string{"userpassword", "unicodepwd", "authpassword"}

type substring struct {
	tag   byte
	value string
}

// filter is one node of a search filter.
type filter struct {
	tag        byte
	children   []filter
	attribute  string
	value      string
	substrings []substring
	// rule and dn belong to an extensible match.
	rule string
	dn   bool
}

func parseFilter(encoded element, depth int) (filter, error) {
	if depth > maxFilterDepth {
		return filter{}, faultf("a search filter nests deeper than %d levels", maxFilterDepth)
	}
	parsed, fields := filter{tag: encoded.tag}, encoded.reader()
	var err error
	switch encoded.tag {
	case filterAnd, filterOr, filterNot:
		for fields.more() {
			inner, err := fields.next()
			if err != nil {
				return filter{}, fmt.Errorf("search filter: %w", err)
			}
			child, err := parseFilter(inner, depth+1)
			if err != nil {
				return filter{}, err
			}
			parsed.children = append(parsed.children, child)
		}
		if encoded.tag == filterNot && len(parsed.children) != 1 {
			return filter{}, faultf("a not filter holds exactly one filter, not %d", len(parsed.children))
		}
	case filterPresent:
		parsed.attribute = string(encoded.content)
	case filterEquality, filterGreaterOrEqual, filterLessOrEqual, filterApprox:
		if parsed.attribute, err = fields.text(tagOctetString, "filter attribute"); err == nil {
			parsed.value, err = fields.text(tagOctetString, "filter assertion value")
		}
	case filterSubstrings:
		var parts element
		if parsed.attribute, err = fields.text(tagOctetString, "filter attribute"); err == nil {
			parts, err = fields.expect(tagSequence, "filter substrings")
		}
		for list := parts.reader(); err == nil && list.more(); {
			var part element
			if part, err = list.next(); err == nil {
				if part.tag != substringInitial && part.tag != substringAny && part.tag != substringFinal {
					return filter{}, faultf("a filter substring has BER tag 0x%02x, which is not initial, any or final", part.tag)
				}
				parsed.substrings = append(parsed.substrings, substring{tag: part.tag, value: string(part.content)})
			}
		}
	case filterExtensible:
		for err == nil && fields.more() {
			var field element
			if field, err = fields.next(); err != nil {
				break
			}
			switch field.tag {
			case extensibleRule:
				parsed.rule = string(field.content)
			case extensibleType:
				parsed.attribute = string(field.content)
			case extensibleValue:
				parsed.value = string(field.content)
			case extensibleDN:
				parsed.dn, err = field.boolean("extensible match dnAttributes")
			}
		}
	default:
		return filter{}, faultf("BER tag 0x%02x is not a search filter", encoded.tag)
	}
	return parsed, err
}

// uncovered names the first filter choice in the tree that the emulator does
// not evaluate, or is empty.
func (f filter) uncovered() string {
	if name, uncovered := uncoveredFilters[f.tag]; uncovered {
		return name
	}
	for _, child := range f.children {
		if name := child.uncovered(); name != "" {
			return name
		}
	}
	return ""
}

// matches evaluates a filter of covered choices. Values compare
// case-insensitively, whatever the attribute.
func (f filter) matches(candidate entry) bool {
	switch f.tag {
	case filterAnd:
		return !slices.ContainsFunc(f.children, func(child filter) bool { return !child.matches(candidate) })
	case filterOr:
		return slices.ContainsFunc(f.children, func(child filter) bool { return child.matches(candidate) })
	case filterNot:
		return !f.children[0].matches(candidate)
	case filterPresent:
		// Every entry has an object class, whether or not the fixture lists it.
		return strings.EqualFold(f.attribute, "objectClass") || len(candidate.values(f.attribute)) > 0
	case filterEquality:
		return slices.ContainsFunc(candidate.values(f.attribute), func(value string) bool { return strings.EqualFold(value, f.value) })
	case filterSubstrings:
		return slices.ContainsFunc(candidate.values(f.attribute), f.matchesSubstrings)
	}
	return false
}

func (f filter) matchesSubstrings(value string) bool {
	rest := strings.ToLower(value)
	for _, part := range f.substrings {
		wanted := strings.ToLower(part.value)
		switch part.tag {
		case substringInitial:
			if !strings.HasPrefix(rest, wanted) {
				return false
			}
			rest = rest[len(wanted):]
		case substringFinal:
			return strings.HasSuffix(rest, wanted)
		default:
			at := strings.Index(rest, wanted)
			if at < 0 {
				return false
			}
			rest = rest[at+len(wanted):]
		}
	}
	return true
}

// String renders the filter as RFC 4515 text, for evidence.
func (f filter) String() string {
	var text strings.Builder
	text.WriteByte('(')
	switch f.tag {
	case filterAnd, filterOr, filterNot:
		text.WriteByte(map[byte]byte{filterAnd: '&', filterOr: '|', filterNot: '!'}[f.tag])
		for _, child := range f.children {
			text.WriteString(child.String())
		}
	case filterPresent:
		text.WriteString(f.attribute + "=*")
	case filterSubstrings:
		text.WriteString(f.attribute + "=")
		for index, part := range f.substrings {
			if part.tag != substringInitial || index > 0 {
				text.WriteByte('*')
			}
			text.WriteString(f.assertion(part.value))
		}
		if len(f.substrings) == 0 || f.substrings[len(f.substrings)-1].tag != substringFinal {
			text.WriteByte('*')
		}
	case filterExtensible:
		text.WriteString(f.attribute)
		if f.dn {
			text.WriteString(":dn")
		}
		if f.rule != "" {
			text.WriteString(":" + f.rule)
		}
		text.WriteString(":=" + f.assertion(f.value))
	default:
		operator := map[byte]string{filterEquality: "=", filterGreaterOrEqual: ">=", filterLessOrEqual: "<=", filterApprox: "~="}[f.tag]
		text.WriteString(f.attribute + operator + f.assertion(f.value))
	}
	text.WriteByte(')')
	return text.String()
}

// assertion renders an asserted value with the RFC 4515 escapes.
func (f filter) assertion(value string) string {
	if slices.Contains(passwordAttributes, strings.ToLower(f.attribute)) {
		return "<redacted>"
	}
	binary := !utf8.ValidString(value)
	var text strings.Builder
	for index := 0; index < len(value); index++ {
		octet := value[index]
		if octet == 0 || strings.IndexByte(`()*\`, octet) >= 0 || (binary && octet >= 0x80) {
			fmt.Fprintf(&text, `\%02x`, octet)
			continue
		}
		text.WriteByte(octet)
	}
	return text.String()
}
