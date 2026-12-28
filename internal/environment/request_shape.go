package environment

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	// MaxPathParameterBytes bounds one path parameter value and MaxQueryBytes
	// the raw query string of an invocation.
	MaxPathParameterBytes = 1024
	MaxQueryBytes         = 8 << 10
)

var placeholderName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// Headers forwarded to and returned from an HTTP application for every
// operation. An operation's request_headers and response_headers extend them.
var (
	baseRequestHeaders  = []string{"Content-Type", "Accept", "If-Match", "If-None-Match"}
	baseResponseHeaders = []string{"Content-Type", "ETag", "Location"}
	// Headers that describe one connection or that Interceptor sets itself.
	reservedRequestHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Host", "Content-Length"}
	// Headers a request can have without anyone being signed in, besides the
	// base request headers.
	unsignedRequestHeaders = []string{"Accept-Encoding", "Cookie", "User-Agent", "X-Forwarded-For", "X-Interceptor-Caller"}
)

// placeholder returns the name inside a "{name}" path segment.
func placeholder(segment string) (string, bool) {
	if len(segment) < 2 || segment[0] != '{' || segment[len(segment)-1] != '}' {
		return "", false
	}
	return segment[1 : len(segment)-1], true
}

// PathParameters returns the names of the operation's path placeholders, in
// path order.
func (o ApplicationOperation) PathParameters() []string {
	var names []string
	for _, segment := range strings.Split(o.Path, "/") {
		if name, ok := placeholder(segment); ok {
			names = append(names, name)
		}
	}
	return names
}

// routeKey identifies an operation's route with every placeholder replaced by
// the same token, so that two templates that match the same requests collide.
func (o ApplicationOperation) routeKey() string {
	segments := strings.Split(o.Path, "/")
	for index, segment := range segments {
		if _, ok := placeholder(segment); ok {
			segments[index] = "{}"
		}
	}
	return strings.ToUpper(strings.TrimSpace(o.Method)) + " " + strings.Join(segments, "/")
}

// ExpandPath substitutes path parameters into the operation's path and returns
// the path and its escaped form. Each value is percent-encoded so that it can
// never add, remove or split a path segment. An operation without placeholders
// returns its path unchanged and no escaped form, exactly as before.
func (o ApplicationOperation) ExpandPath(parameters map[string]string) (decoded, escaped string, err error) {
	names := o.PathParameters()
	for name := range parameters {
		if !slices.Contains(names, name) {
			return "", "", fmt.Errorf("operation %s declares no path parameter %q (it declares %s)", o.ID, name, describeNames(names))
		}
	}
	if len(names) == 0 {
		return o.Path, "", nil
	}
	plain := strings.Split(o.Path, "/")
	encoded := slices.Clone(plain)
	for index, segment := range plain {
		name, ok := placeholder(segment)
		if !ok {
			encoded[index] = (&url.URL{Path: segment}).EscapedPath()
			continue
		}
		value, supplied := parameters[name]
		switch {
		case !supplied:
			return "", "", fmt.Errorf("operation %s requires path parameter %q", o.ID, name)
		case len(value) < 1 || len(value) > MaxPathParameterBytes:
			return "", "", fmt.Errorf("path parameter %q must be between 1 and %d bytes, not %d", name, MaxPathParameterBytes, len(value))
		case value == "." || value == "..":
			return "", "", fmt.Errorf("path parameter %q may not be %q", name, value)
		}
		plain[index], encoded[index] = value, url.PathEscape(value)
	}
	return strings.Join(plain, "/"), strings.Join(encoded, "/"), nil
}

func describeNames(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// ValidateQuery checks a raw query string supplied with an invocation.
func (o ApplicationOperation) ValidateQuery(query string) error {
	if query == "" {
		return nil
	}
	if !o.Query {
		return fmt.Errorf("operation %s does not declare query: true", o.ID)
	}
	if len(query) > MaxQueryBytes {
		return fmt.Errorf("query is %d bytes; the limit is %d", len(query), MaxQueryBytes)
	}
	if strings.HasPrefix(query, "?") || strings.Contains(query, "#") {
		return fmt.Errorf("query must not start with '?' or contain '#'")
	}
	for index := 0; index < len(query); index++ {
		if query[index] <= 0x20 || query[index] == 0x7f {
			return fmt.Errorf("query contains a space or control character at byte %d", index)
		}
	}
	return nil
}

func headerAllowed(base, declared []string, name string) bool {
	canonical := http.CanonicalHeaderKey(name)
	if slices.Contains(base, canonical) {
		return true
	}
	return slices.ContainsFunc(declared, func(candidate string) bool { return http.CanonicalHeaderKey(candidate) == canonical })
}

// ForwardsRequestHeader reports whether a caller-supplied header is sent to the
// application for this operation.
func (o ApplicationOperation) ForwardsRequestHeader(name string) bool {
	return headerAllowed(baseRequestHeaders, o.RequestHeaders, name)
}

// ReturnedResponseHeaders lists the response headers returned to the caller
// for this operation, in canonical form.
func (o ApplicationOperation) ReturnedResponseHeaders() []string {
	names := slices.Clone(baseResponseHeaders)
	for _, name := range o.ResponseHeaders {
		if canonical := http.CanonicalHeaderKey(name); !slices.Contains(names, canonical) {
			names = append(names, canonical)
		}
	}
	return names
}

func validHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, character := range name {
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", character)) {
			return false
		}
	}
	return true
}

// validateRequestShapes checks the path placeholders, query flag and declared
// headers of every operation.
func validateRequestShapes(blueprint *Blueprint) []error {
	var failures []error
	add := func(format string, arguments ...any) { failures = append(failures, fmt.Errorf(format, arguments...)) }
	identityHeader := ""
	if inbound := blueprint.Identity.Inbound; inbound != nil {
		identityHeader = inbound.Header()
	}
	isHTTP := blueprint.Application.Interface.Adapter == "http"
	routes := map[string]ApplicationOperation{}
	for index, operation := range blueprint.Application.Interface.Operations {
		prefix := fmt.Sprintf("application.interface.operations[%d]", index)
		if !isHTTP {
			if operation.Query || len(operation.RequestHeaders) != 0 || len(operation.ResponseHeaders) != 0 {
				add("%s query, request_headers and response_headers are valid only for the HTTP interface", prefix)
			}
			continue
		}
		seen := map[string]struct{}{}
		for _, segment := range strings.Split(operation.Path, "/") {
			name, isPlaceholder := placeholder(segment)
			if !isPlaceholder {
				if strings.ContainsAny(segment, "{}") {
					add("%s.path segment %q must be a whole {name} placeholder or contain no braces", prefix, segment)
				}
				continue
			}
			if !placeholderName.MatchString(name) {
				add("%s.path placeholder %q must match %s", prefix, name, placeholderName)
			}
			if _, duplicate := seen[name]; duplicate {
				add("%s.path repeats placeholder %q", prefix, name)
			}
			seen[name] = struct{}{}
		}
		// Identical paths are reported as duplicates elsewhere; this catches
		// templates that differ only in their placeholder names.
		key := operation.routeKey()
		if other, exists := routes[key]; exists && other.Path != operation.Path {
			add("%s matches the same requests as operation %s (%s)", prefix, other.ID, key)
		} else if !exists {
			routes[key] = operation
		}
		for field, names := range map[string][]string{"request_headers": operation.RequestHeaders, "response_headers": operation.ResponseHeaders} {
			declared := map[string]struct{}{}
			for _, name := range names {
				canonical := http.CanonicalHeaderKey(name)
				switch {
				case !validHeaderName(name):
					add("%s.%s contains invalid header name %q", prefix, field, name)
				case field == "request_headers" && slices.Contains(reservedRequestHeaders, canonical):
					add("%s.request_headers may not forward %s", prefix, canonical)
				case field == "request_headers" && identityHeader != "" && canonical == http.CanonicalHeaderKey(identityHeader):
					add("%s.request_headers may not forward %s, the inbound identity header", prefix, canonical)
				}
				if _, duplicate := declared[canonical]; duplicate {
					add("%s.%s repeats %s", prefix, field, canonical)
				}
				declared[canonical] = struct{}{}
			}
		}
	}
	return failures
}
