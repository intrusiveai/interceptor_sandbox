package environment

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/kinds"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const (
	// InterfaceListenerID is the reserved ID of the application's HTTPS
	// interface listener.
	InterfaceListenerID = "interface"
	// TransportServiceID is the reserved managed service that holds each
	// switchable service's current encryption level.
	TransportServiceID  = "interceptor-transport"
	TransportCollection = "encryption"

	// PlaceholderHostname is the name on the server certificate of an
	// environment that uses TLS material but declares no simulated hostname.
	PlaceholderHostname = "sandbox.interceptor.invalid"
)

// serviceKind describes how one kind of service meets the shared TLS layer.
type serviceKind struct {
	// http marks a service served by hostname on the shared front door.
	http     bool
	protocol string
	// start returns direct or upgrade; options select it for some protocols.
	start func(options map[string]any) (string, error)
}

func fixedStart(value string) func(map[string]any) (string, error) {
	return func(map[string]any) (string, error) { return value, nil }
}

var serviceKinds = map[string]serviceKind{
	"fixture_http":  {http: true, protocol: "https", start: fixedStart(tlsprofile.StartDirect)},
	"stateful_http": {http: true, protocol: "https", start: fixedStart(tlsprofile.StartDirect)},
	"mcp_http":      {http: true, protocol: "https", start: fixedStart(tlsprofile.StartDirect)},
	"postgresql":    {protocol: "postgresql", start: fixedStart(tlsprofile.StartUpgrade)},
}

// kindOf describes a built-in service kind or a protocol emulator.
func kindOf(name string) (serviceKind, bool) {
	if kind, known := serviceKinds[name]; known {
		return kind, true
	}
	if emulator, known := kinds.ByName(name); known {
		return serviceKind{http: emulator.HTTP != nil, protocol: emulator.Protocol, start: emulator.Start}, true
	}
	return serviceKind{}, false
}

// EmulatorDefinition gathers what a protocol emulator needs to validate and to
// run: its options, its sealed fixture and the credentials it accepts. root is
// the directory the Blueprint's assets are read from.
func (b *Blueprint) EmulatorDefinition(root string, service Service) (emulators.Kind, emulators.Definition, error) {
	kind, known := kinds.ByName(service.Kind)
	if !known {
		return emulators.Kind{}, emulators.Definition{}, fmt.Errorf("service %s kind %q is not a protocol emulator", service.ID, service.Kind)
	}
	read := func(relative string) ([]byte, error) {
		clean := filepath.Clean(filepath.FromSlash(relative))
		full := filepath.Join(root, clean)
		if relative == "" || filepath.IsAbs(clean) || !pathWithin(full, root) {
			return nil, fmt.Errorf("asset %q must be a relative path within the Blueprint", relative)
		}
		return os.ReadFile(full)
	}
	definition := emulators.Definition{ID: service.ID, Kind: service.Kind, Listen: service.Listen, Hostnames: slices.Clone(service.Hostnames), Options: service.Options, FixturePath: service.Fixtures, ReadAsset: read, Credentials: map[string]string{}}
	for _, credential := range b.Credentials {
		if credential.AcceptedBy == service.ID {
			definition.Credentials[credential.ID] = credential.Value
		}
	}
	if service.Fixtures != "" {
		fixture, err := read(service.Fixtures)
		if err != nil {
			return kind, definition, fmt.Errorf("service %s fixtures %s: %w", service.ID, service.Fixtures, err)
		}
		definition.Fixture = fixture
	}
	return kind, definition, nil
}

// validateEmulator checks a protocol emulator's declaration and returns the
// sealed assets it uses.
func validateEmulator(root, prefix string, blueprint *Blueprint, service Service) (assets []string, failures []error) {
	add := func(format string, arguments ...any) { failures = append(failures, fmt.Errorf(format, arguments...)) }
	kind, _ := kinds.ByName(service.Kind)
	if !blueprint.Network.DNS.Enabled || !blueprint.Network.TLS.Enabled {
		add("%s %s requires network.dns and network.tls to be enabled", prefix, service.Kind)
	}
	if len(service.Hostnames) == 0 {
		add("%s.hostnames requires at least one hostname for %s", prefix, service.Kind)
	}
	if service.Authorization != nil || service.Seed != "" || service.Routes != "" || service.Tools != "" || service.Endpoint != "" || service.Implementation != "" || service.ExportContracts || len(service.Injections.CreateCollections) != 0 {
		add("%s %s accepts only id, kind, listen, hostnames, options, fixtures and encryption", prefix, service.Kind)
	}
	switch {
	case kind.Fixtures && service.Fixtures == "":
		add("%s.fixtures is required for %s", prefix, service.Kind)
		return nil, failures
	case !kind.Fixtures && service.Fixtures != "":
		add("%s.fixtures is not used by %s", prefix, service.Kind)
		return nil, failures
	}
	if _, err := kind.Start(service.Options); err != nil {
		add("%s.options: %w", prefix, err)
	}
	_, definition, err := blueprint.EmulatorDefinition(root, service)
	if err != nil {
		add("%s: %w", prefix, err)
		return nil, failures
	}
	if service.Fixtures != "" {
		assets = append(assets, service.Fixtures)
	}
	referenced, err := kind.Validate(definition)
	if err != nil {
		add("%s: %w", prefix, err)
	}
	return append(assets, referenced...), failures
}

// TransportInterface is one simulated service with an encrypted path.
type TransportInterface struct {
	ID        string
	Kind      string
	Protocol  string
	Start     string
	Hostnames []string
	Levels    []string
	Default   string
	// Switchable is true when the Blueprint declares the service's levels.
	Switchable bool
}

// ListenerInterface is one TLS listener of the application.
type ListenerInterface struct {
	ID         string
	Address    string
	ServerName string
	Protocol   string
	ALPN       []string
	Levels     []string
	Default    string
}

// ModelEndpointVariable is the launch environment variable that declares the
// application's model endpoint. An environment without it uses no model.
const ModelEndpointVariable = "MODEL_BASE_URL"

// UsesModel reports whether the application declares a model endpoint.
func (b *Blueprint) UsesModel() bool {
	_, declared := b.Application.Launch.Environment[ModelEndpointVariable]
	return declared
}

// UsesTLSMaterial reports whether the environment needs generated certificates.
func (b *Blueprint) UsesTLSMaterial() bool { return b.Network.TLS.Enabled }

// SimulatedHostnames returns every hostname a server certificate must cover.
func (b *Blueprint) SimulatedHostnames() []string {
	seen := map[string]struct{}{}
	add := func(values ...string) {
		for _, value := range values {
			seen[strings.ToLower(strings.TrimSuffix(value, "."))] = struct{}{}
		}
	}
	for _, service := range b.Services {
		add(service.Hostnames...)
	}
	for _, service := range b.AttackerServices {
		add(service.Hostnames...)
	}
	for _, issuer := range b.Identity.Issuers {
		add(issuer.Hostnames...)
	}
	for _, seam := range b.Network.HTTPSSeams {
		add(seam.Hostname)
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func selection(value *EncryptionSelection) ([]string, string, bool) {
	if value == nil {
		return []string{tlsprofile.DefaultLevelID}, tlsprofile.DefaultLevelID, false
	}
	return slices.Clone(value.Levels), value.Default, true
}

// TransportInterfaces returns every simulated service that has an encrypted
// path, sorted by ID.
func (b *Blueprint) TransportInterfaces() []TransportInterface {
	var result []TransportInterface
	if !b.Network.TLS.Enabled {
		return result
	}
	add := func(id, kind, protocol, start string, hostnames []string, encryption *EncryptionSelection) {
		levels, fallback, switchable := selection(encryption)
		result = append(result, TransportInterface{ID: id, Kind: kind, Protocol: protocol, Start: start, Hostnames: slices.Clone(hostnames), Levels: levels, Default: fallback, Switchable: switchable})
	}
	for _, service := range b.Services {
		kind, known := kindOf(service.Kind)
		if !known || len(service.Hostnames) == 0 {
			continue
		}
		start, err := kind.start(service.Options)
		if err != nil {
			continue
		}
		add(service.ID, service.Kind, kind.protocol, start, service.Hostnames, service.Encryption)
	}
	for _, service := range b.AttackerServices {
		if len(service.Hostnames) != 0 {
			add(service.ID, service.Kind, "https", tlsprofile.StartDirect, service.Hostnames, service.Encryption)
		}
	}
	for _, issuer := range b.Identity.Issuers {
		if len(issuer.Hostnames) != 0 {
			add(issuer.ID, issuer.Kind, "https", tlsprofile.StartDirect, issuer.Hostnames, issuer.Encryption)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

// TransportInterface returns one service's transport description.
func (b *Blueprint) TransportInterface(id string) (TransportInterface, bool) {
	for _, entry := range b.TransportInterfaces() {
		if entry.ID == id {
			return entry, true
		}
	}
	return TransportInterface{}, false
}

func listenerALPN(protocol string) []string {
	switch protocol {
	case "https":
		return []string{"http/1.1"}
	case "grpc":
		return []string{"h2"}
	}
	return nil
}

// InterfaceUsesTLS reports whether the application's HTTP interface is an
// https listener.
func (b *Blueprint) InterfaceUsesTLS() bool {
	http := b.Application.Interface.HTTP
	return b.Application.Interface.Adapter == "http" && http != nil && strings.HasPrefix(http.Listen, "https://")
}

// ApplicationListeners returns every TLS listener of the application: the
// reserved interface listener when it is https, then the declared listeners in
// ID order.
func (b *Blueprint) ApplicationListeners() []ListenerInterface {
	var result []ListenerInterface
	if b.InterfaceUsesTLS() {
		http := b.Application.Interface.HTTP
		address := ""
		if parsed, err := url.Parse(http.Listen); err == nil {
			address = parsed.Host
		}
		levels, fallback, _ := selection(http.Encryption)
		result = append(result, ListenerInterface{ID: InterfaceListenerID, Address: address, ServerName: http.ServerName, Protocol: "https", ALPN: listenerALPN("https"), Levels: levels, Default: fallback})
	}
	declared := make([]ListenerInterface, 0, len(b.Application.Listeners))
	for _, listener := range b.Application.Listeners {
		protocol := listener.Protocol
		if protocol == "" {
			protocol = "tls"
		}
		levels, fallback, _ := selection(listener.Encryption)
		declared = append(declared, ListenerInterface{ID: listener.ID, Address: listener.Listen, ServerName: listener.ServerName, Protocol: protocol, ALPN: listenerALPN(protocol), Levels: levels, Default: fallback})
	}
	sort.Slice(declared, func(i, j int) bool { return declared[i].ID < declared[j].ID })
	return append(result, declared...)
}

// ApplicationListener returns one declared TLS listener of the application.
func (b *Blueprint) ApplicationListener(id string) (ListenerInterface, bool) {
	for _, entry := range b.ApplicationListeners() {
		if entry.ID == id {
			return entry, true
		}
	}
	return ListenerInterface{}, false
}

// EncryptionLevel returns one level in its applied form, with every default
// expanded. interceptor-default presents the first declared certificate
// algorithm.
func (b *Blueprint) EncryptionLevel(id string) (tlsprofile.Level, error) {
	if id == tlsprofile.DefaultLevelID {
		return tlsprofile.DefaultLevel(b.Network.TLS.Algorithms()[0])
	}
	for _, level := range b.Network.TLS.EncryptionLevels {
		if level.ID == id {
			return level.Resolved()
		}
	}
	return tlsprofile.Level{}, fmt.Errorf("encryption level %q is not declared", id)
}

// EncryptionLevels returns every level the environment can use, including
// interceptor-default, in applied form and sorted by ID.
func (b *Blueprint) EncryptionLevels() ([]tlsprofile.Level, error) {
	ids := []string{tlsprofile.DefaultLevelID}
	for _, level := range b.Network.TLS.EncryptionLevels {
		ids = append(ids, level.ID)
	}
	sort.Strings(ids)
	result := make([]tlsprofile.Level, 0, len(ids))
	for _, id := range ids {
		level, err := b.EncryptionLevel(id)
		if err != nil {
			return nil, err
		}
		result = append(result, level)
	}
	return result, nil
}

// validateTransport checks everything the PQC extension adds to the Blueprint
// and returns the assets it references. ids holds every service, attacker
// service and issuer ID already validated.
func validateTransport(root string, blueprint *Blueprint, ids map[string]string, listens map[string]string) ([]string, []error) {
	var failures []error
	var assets []string
	add := func(format string, arguments ...any) { failures = append(failures, fmt.Errorf(format, arguments...)) }
	configuration := blueprint.Network.TLS

	for _, reserved := range []string{InterfaceListenerID, TransportServiceID} {
		if owner, used := ids[reserved]; used {
			add("%s uses the reserved ID %q", owner, reserved)
		}
	}
	if !configuration.Enabled {
		if len(configuration.CertificateAlgorithms) != 0 || configuration.ApplicationTrustAsset != "" || len(configuration.ApplicationIdentities) != 0 || len(configuration.EncryptionLevels) != 0 {
			add("network.tls certificate_algorithms, application_trust_asset, application_identities and encryption_levels require enabled: true")
		}
	}

	algorithms := configuration.Algorithms()
	seenAlgorithms := map[string]bool{}
	for index, name := range configuration.CertificateAlgorithms {
		if _, known := tlsprofile.CertificateAlgorithmByName(name); !known {
			add("network.tls.certificate_algorithms[%d] %q is not a catalog certificate algorithm", index, name)
		}
		if seenAlgorithms[name] {
			add("network.tls.certificate_algorithms repeats %q", name)
		}
		seenAlgorithms[name] = true
	}

	if configuration.ApplicationTrustAsset != "" {
		assets = append(assets, configuration.ApplicationTrustAsset)
		// A symlink is sealed by its target path, not by what it points to, so
		// the trusted roots could change without resealing.
		path := filepath.Join(root, filepath.FromSlash(configuration.ApplicationTrustAsset))
		content, err := []byte(nil), error(nil)
		if info, statErr := os.Lstat(path); statErr != nil {
			err = statErr
		} else if !info.Mode().IsRegular() {
			err = fmt.Errorf("must be a regular file, not %s", info.Mode().Type())
		} else if content, err = os.ReadFile(path); err == nil {
			_, err = tlsprofile.NewMaterial(nil, content)
		}
		if err != nil {
			add("network.tls.application_trust_asset %s: %v", configuration.ApplicationTrustAsset, err)
		}
	}

	identityIDs := map[string]struct{}{}
	for index, identity := range configuration.ApplicationIdentities {
		prefix := fmt.Sprintf("network.tls.application_identities[%d]", index)
		if err := validateID(prefix+".id", identity.ID, identityIDs); err != nil {
			failures = append(failures, err)
		}
		if !slices.Contains(algorithms, identity.Algorithm) {
			add("%s.algorithm %q is not declared in network.tls.certificate_algorithms", prefix, identity.Algorithm)
		}
		switch identity.Usage {
		case tlsprofile.UsageServer:
			if len(identity.Hostnames) == 0 || identity.CommonName != "" {
				add("%s with usage server requires hostnames and no common_name", prefix)
			}
			for _, hostname := range identity.Hostnames {
				if !validDNSHostname(hostname) {
					add("%s hostname %q is invalid", prefix, hostname)
				}
			}
		case tlsprofile.UsageClient:
			if identity.CommonName == "" || len(identity.Hostnames) != 0 || len(identity.CommonName) > 64 || strings.ContainsAny(identity.CommonName, "\x00\r\n") {
				add("%s with usage client requires a common_name of at most 64 characters and no hostnames", prefix)
			}
		default:
			add("%s.usage %q is not server or client", prefix, identity.Usage)
		}
	}

	levels := map[string]tlsprofile.Level{}
	for index, level := range configuration.EncryptionLevels {
		prefix := fmt.Sprintf("network.tls.encryption_levels[%d]", index)
		if !identifierPattern.MatchString(level.ID) {
			add("%s.id must be a lowercase identifier", prefix)
			continue
		}
		if level.ID == tlsprofile.DefaultLevelID {
			add("%s redefines the built-in level %q", prefix, tlsprofile.DefaultLevelID)
			continue
		}
		if _, duplicate := levels[level.ID]; duplicate {
			add("%s.id %q is duplicated", prefix, level.ID)
			continue
		}
		if err := level.Validate(algorithms); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", prefix, err))
			continue
		}
		levels[level.ID] = level
	}
	if fallback, err := tlsprofile.DefaultLevel(algorithms[0]); err == nil {
		levels[tlsprofile.DefaultLevelID] = fallback
	} else {
		failures = append(failures, err)
	}

	// Whether a level can complete a handshake is decided by the engine, once
	// per level and role the Blueprint uses it in.
	checked := map[string]bool{}
	use := func(owner string, value *EncryptionSelection, role, start string) {
		if value == nil {
			return
		}
		if len(value.Levels) == 0 {
			add("%s.encryption.levels must not be empty", owner)
			return
		}
		if !slices.Contains(value.Levels, value.Default) {
			add("%s.encryption.default %q is not one of its levels", owner, value.Default)
		}
		seen := map[string]bool{}
		for _, id := range value.Levels {
			if seen[id] {
				add("%s.encryption.levels repeats %q", owner, id)
				continue
			}
			seen[id] = true
			level, declared := levels[id]
			if !declared {
				add("%s.encryption.levels names %q, which network.tls.encryption_levels does not define", owner, id)
				continue
			}
			if err := level.ValidateRole(role); err != nil {
				failures = append(failures, fmt.Errorf("%s.encryption: %w", owner, err))
				continue
			}
			if level.Behavior == tlsprofile.BehaviorWithhold && start != tlsprofile.StartUpgrade {
				add("%s.encryption: level %q withholds encryption, which is valid only for a service whose protocol starts unencrypted and upgrades", owner, id)
				continue
			}
			if key := role + "\x00" + id; !checked[key] {
				checked[key] = true
				if err := tlsprofile.Check(level, role); err != nil {
					failures = append(failures, fmt.Errorf("%s.encryption: %w", owner, err))
				}
			}
		}
	}

	for index, service := range blueprint.Services {
		owner := fmt.Sprintf("services[%d]", index)
		kind, known := kindOf(service.Kind)
		if service.Encryption == nil || !known {
			continue
		}
		if !configuration.Enabled || len(service.Hostnames) == 0 {
			add("%s.encryption requires network.tls enabled and a declared hostname", owner)
			continue
		}
		start, err := kind.start(service.Options)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", owner, err))
			continue
		}
		use(owner, service.Encryption, tlsprofile.RoleServer, start)
	}
	for index, service := range blueprint.AttackerServices {
		owner := fmt.Sprintf("attacker_services[%d]", index)
		if service.Encryption != nil && (!configuration.Enabled || len(service.Hostnames) == 0) {
			add("%s.encryption requires network.tls enabled and a declared hostname", owner)
			continue
		}
		use(owner, service.Encryption, tlsprofile.RoleServer, tlsprofile.StartDirect)
	}
	for index, issuer := range blueprint.Identity.Issuers {
		owner := fmt.Sprintf("identity.issuers[%d]", index)
		if issuer.Encryption != nil && (!configuration.Enabled || len(issuer.Hostnames) == 0) {
			add("%s.encryption requires network.tls enabled and a declared hostname", owner)
			continue
		}
		use(owner, issuer.Encryption, tlsprofile.RoleServer, tlsprofile.StartDirect)
	}

	checkUnusedLevels := func() {
		// A level no interface uses yet is still checked, so that a level the
		// engine cannot perform is rejected where it is declared.
		for index, declared := range configuration.EncryptionLevels {
			level, valid := levels[declared.ID]
			if !valid || checked[tlsprofile.RoleServer+"\x00"+level.ID] || checked[tlsprofile.RoleClient+"\x00"+level.ID] {
				continue
			}
			role := tlsprofile.RoleServer
			if level.Certificate == "" {
				role = tlsprofile.RoleClient
			}
			if err := tlsprofile.Check(level, role); err != nil {
				failures = append(failures, fmt.Errorf("network.tls.encryption_levels[%d]: %w", index, err))
			}
		}
	}

	needsMaterial := func(owner string) {
		if !configuration.Enabled {
			add("%s requires network.tls enabled, which provides the sandbox roots and certificates", owner)
		}
	}
	if http := blueprint.Application.Interface.HTTP; http != nil {
		owner := "application.interface.http"
		if blueprint.InterfaceUsesTLS() {
			needsMaterial(owner + " with an https listener")
			if !validDNSHostname(http.ServerName) {
				add("%s.server_name must be a DNS name when listen is an https URL", owner)
			}
			use(owner, http.Encryption, tlsprofile.RoleClient, tlsprofile.StartDirect)
		} else if http.ServerName != "" || http.Encryption != nil {
			add("%s.server_name and encryption are valid only when listen is an https URL", owner)
		}
	}
	for index, listener := range blueprint.Application.Listeners {
		owner := fmt.Sprintf("application.listeners[%d]", index)
		needsMaterial(owner)
		if !identifierPattern.MatchString(listener.ID) {
			add("%s.id must be a lowercase identifier", owner)
		} else if previous, used := ids[listener.ID]; used {
			add("%s.id %q conflicts with %s", owner, listener.ID, previous)
		} else if listener.ID == InterfaceListenerID || listener.ID == TransportServiceID {
			add("%s uses the reserved ID %q", owner, listener.ID)
		} else {
			ids[listener.ID] = owner
		}
		if err := validateListen(owner+".listen", listener.Listen, listens, listener.ID); err != nil {
			failures = append(failures, err)
		}
		if !validDNSHostname(listener.ServerName) {
			add("%s.server_name must be a DNS name", owner)
		}
		switch listener.Protocol {
		case "", "tls", "https", "grpc":
		default:
			add("%s.protocol %q is not https, grpc or tls", owner, listener.Protocol)
		}
		use(owner, listener.Encryption, tlsprofile.RoleClient, tlsprofile.StartDirect)
	}

	checkUnusedLevels()

	if value := blueprint.Limits.MaxHandshakeRecords; value < 0 || value > 1_000_000 {
		add("limits.max_handshake_records must be between 1 and 1000000")
	}
	if value := blueprint.Limits.MaxProbes; value < 0 || value > 100_000 {
		add("limits.max_probes must be between 1 and 100000")
	}
	return assets, failures
}

// validateInterfaceURL accepts the http and https forms of the application's
// HTTP interface listener.
func validateInterfaceURL(name, value string) error {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("%s must be an http or https loopback URL", name)
	}
	if parsed.Scheme == "https" {
		if _, port, err := net.SplitHostPort(parsed.Host); err != nil || port == "" {
			return fmt.Errorf("%s must name a port when it is an https URL", name)
		}
	}
	if !isLoopbackHost(parsed.Hostname()) {
		return fmt.Errorf("%s host must be loopback", name)
	}
	return nil
}
