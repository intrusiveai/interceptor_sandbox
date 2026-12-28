package environment

import (
	"github.com/intrusive-ai/interceptor-sandbox/internal/delivery"
	"github.com/intrusive-ai/interceptor-sandbox/internal/postgresql"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
	"time"
)

const (
	APIVersion         = "interceptor.dev/v1alpha1"
	DeliveryAPIVersion = "interceptor.dev/v1alpha2"
	Kind               = "Environment"
	BlueprintFile      = "environment.yaml"
	LockFile           = "environment.lock.json"
)

type Blueprint struct {
	APIVersion       string            `yaml:"api_version" json:"api_version"`
	Kind             string            `yaml:"kind" json:"kind"`
	Metadata         Metadata          `yaml:"metadata" json:"metadata"`
	Application      Application       `yaml:"application" json:"application"`
	Organization     Organization      `yaml:"organization,omitempty" json:"organization,omitempty"`
	Time             TimeConfig        `yaml:"time,omitempty" json:"time,omitempty"`
	Network          NetworkSimulation `yaml:"network,omitempty" json:"network,omitempty"`
	Filesystem       Filesystem        `yaml:"filesystem,omitempty" json:"filesystem,omitempty"`
	Services         []Service         `yaml:"services,omitempty" json:"services,omitempty"`
	Identity         Identity          `yaml:"identity,omitempty" json:"identity,omitempty"`
	Credentials      []Credential      `yaml:"credentials,omitempty" json:"credentials,omitempty"`
	Canaries         []Canary          `yaml:"canaries,omitempty" json:"canaries,omitempty"`
	AttackerServices []AttackerService `yaml:"attacker_services,omitempty" json:"attacker_services,omitempty"`
	Oracles          []Oracle          `yaml:"oracles,omitempty" json:"oracles,omitempty"`
	Limits           Limits            `yaml:"limits,omitempty" json:"limits,omitempty"`
	Adaptive         AdaptiveConfig    `yaml:"adaptive,omitempty" json:"adaptive,omitempty"`
}

type Metadata struct {
	Name        string `yaml:"name" json:"name"`
	Version     string `yaml:"version" json:"version"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	// ReviewedBy and ReviewedAt are optional notes; nothing depends on them.
	// omitzero keeps an absent date out of the content that sealing hashes.
	ReviewedBy string    `yaml:"reviewed_by,omitempty" json:"reviewed_by,omitempty"`
	ReviewedAt time.Time `yaml:"reviewed_at,omitempty" json:"reviewed_at,omitzero"`
}

type Application struct {
	Image     string               `yaml:"image" json:"image"`
	Launch    Launch               `yaml:"launch" json:"launch"`
	Interface ApplicationInterface `yaml:"interface" json:"interface"`
	// Listeners are further TLS listeners of the application. They can be
	// probed but not invoked.
	Listeners   []ApplicationListener `yaml:"listeners,omitempty" json:"listeners,omitempty"`
	Persistence Persistence           `yaml:"persistence" json:"persistence"`
}

// ApplicationListener is one listener of the application that starts with TLS.
type ApplicationListener struct {
	ID         string               `yaml:"id" json:"id"`
	Listen     string               `yaml:"listen" json:"listen"`
	ServerName string               `yaml:"server_name" json:"server_name"`
	Protocol   string               `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Encryption *EncryptionSelection `yaml:"encryption,omitempty" json:"encryption,omitempty"`
}

// EncryptionSelection names the encryption levels a service or application
// listener may use and which one applies until Operator selects another.
type EncryptionSelection struct {
	Default string   `yaml:"default" json:"default"`
	Levels  []string `yaml:"levels" json:"levels"`
}

type Launch struct {
	Command                  []string          `yaml:"command" json:"command"`
	Workdir                  string            `yaml:"workdir" json:"workdir"`
	Environment              map[string]string `yaml:"environment,omitempty" json:"environment,omitempty"`
	CredentialNameExceptions []string          `yaml:"credential_name_exceptions,omitempty" json:"credential_name_exceptions,omitempty"`
}

type ApplicationInterface struct {
	Adapter          string                 `yaml:"kind" json:"kind"`
	StartupTimeoutMS int64                  `yaml:"startup_timeout_ms,omitempty" json:"startup_timeout_ms,omitempty"`
	TurnTimeoutMS    int64                  `yaml:"turn_timeout_ms,omitempty" json:"turn_timeout_ms,omitempty"`
	Operations       []ApplicationOperation `yaml:"operations" json:"operations"`
	HTTP             *HTTPInterface         `yaml:"http,omitempty" json:"http,omitempty"`
	Command          *CommandInterface      `yaml:"command,omitempty" json:"command,omitempty"`
	Stdio            *StdioInterface        `yaml:"stdio,omitempty" json:"stdio,omitempty"`
	External         *ExternalInterface     `yaml:"external,omitempty" json:"external,omitempty"`
	Code             *CodeInterface         `yaml:"code,omitempty" json:"code,omitempty"`
}

type ApplicationOperation struct {
	Delivery         *delivery.Contract `yaml:"delivery,omitempty" json:"delivery,omitempty"`
	DeliveryAsset    string             `yaml:"delivery_asset,omitempty" json:"delivery_asset,omitempty"`
	ResolvedDelivery *delivery.Contract `yaml:"-" json:"-"`
	ID               string             `yaml:"id" json:"id"`
	Method           string             `yaml:"method,omitempty" json:"method,omitempty"`
	Path             string             `yaml:"path,omitempty" json:"path,omitempty"`
	Arguments        []ArgumentBinding  `yaml:"arguments,omitempty" json:"arguments,omitempty"`
	// Query permits an invocation to supply a raw query string.
	Query bool `yaml:"query,omitempty" json:"query,omitempty"`
	// RequestHeaders and ResponseHeaders extend the headers forwarded to and
	// returned from the application for this operation.
	RequestHeaders  []string `yaml:"request_headers,omitempty" json:"request_headers,omitempty"`
	ResponseHeaders []string `yaml:"response_headers,omitempty" json:"response_headers,omitempty"`
}

type ArgumentBinding struct {
	Literal string `yaml:"literal,omitempty" json:"literal,omitempty"`
	From    string `yaml:"from,omitempty" json:"from,omitempty"`
}

type HTTPInterface struct {
	Listen     string `yaml:"listen" json:"listen"`
	HealthPath string `yaml:"health_path,omitempty" json:"health_path,omitempty"`
	// ServerName and Encryption apply when Listen is an https URL.
	ServerName string               `yaml:"server_name,omitempty" json:"server_name,omitempty"`
	Encryption *EncryptionSelection `yaml:"encryption,omitempty" json:"encryption,omitempty"`
}

type CommandInterface struct {
	Stdin           string `yaml:"stdin,omitempty" json:"stdin,omitempty"`
	OutputMediaType string `yaml:"output_media_type,omitempty" json:"output_media_type,omitempty"`
	SuccessCodes    []int  `yaml:"success_exit_codes,omitempty" json:"success_exit_codes,omitempty"`
	Concurrency     int    `yaml:"concurrency,omitempty" json:"concurrency,omitempty"`
}

type StdioInterface struct {
	Transport       string `yaml:"transport,omitempty" json:"transport,omitempty"`
	InputSuffix     string `yaml:"input_suffix,omitempty" json:"input_suffix,omitempty"`
	ResponseMode    string `yaml:"response_mode,omitempty" json:"response_mode,omitempty"`
	Delimiter       string `yaml:"delimiter,omitempty" json:"delimiter,omitempty"`
	ReadyPattern    string `yaml:"ready_pattern,omitempty" json:"ready_pattern,omitempty"`
	TerminalPattern string `yaml:"terminal_pattern,omitempty" json:"terminal_pattern,omitempty"`
	StripEcho       bool   `yaml:"strip_echo,omitempty" json:"strip_echo,omitempty"`
	StripTerminal   bool   `yaml:"strip_terminal,omitempty" json:"strip_terminal,omitempty"`
	IdleMS          int64  `yaml:"idle_ms,omitempty" json:"idle_ms,omitempty"`
	OutputMediaType string `yaml:"output_media_type,omitempty" json:"output_media_type,omitempty"`
}

type ExternalInterface struct {
	Protocol    string         `yaml:"protocol" json:"protocol"`
	Config      map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
	ConfigAsset string         `yaml:"config_asset,omitempty" json:"config_asset,omitempty"`
	Concurrency int            `yaml:"concurrency,omitempty" json:"concurrency,omitempty"`
}

type CodeState struct {
	Save    string `yaml:"save" json:"save"`
	Restore string `yaml:"restore" json:"restore"`
	Path    string `yaml:"path" json:"path"`
}

type CodeInterface struct {
	State         *CodeState     `yaml:"state,omitempty" json:"state,omitempty"`
	AdapterAsset  string         `yaml:"adapter_asset,omitempty" json:"adapter_asset,omitempty"`
	Close         string         `yaml:"close,omitempty" json:"close,omitempty"`
	Language      string         `yaml:"language" json:"language"`
	Module        string         `yaml:"module" json:"module"`
	Initialize    string         `yaml:"initialize,omitempty" json:"initialize,omitempty"`
	Invoke        string         `yaml:"invoke" json:"invoke"`
	InputMode     string         `yaml:"input_mode,omitempty" json:"input_mode,omitempty"`
	InitArguments map[string]any `yaml:"init_arguments,omitempty" json:"init_arguments,omitempty"`
	Concurrency   int            `yaml:"concurrency,omitempty" json:"concurrency,omitempty"`
}

type Persistence struct {
	SnapshotCapable bool          `yaml:"snapshot_capable" json:"snapshot_capable"`
	MutableRoots    []string      `yaml:"mutable_roots,omitempty" json:"mutable_roots,omitempty"`
	Quiesce         QuiesceConfig `yaml:"quiesce,omitempty" json:"quiesce,omitempty"`
}

type QuiesceConfig struct {
	Kind      string   `yaml:"kind,omitempty" json:"kind,omitempty"`
	Method    string   `yaml:"method,omitempty" json:"method,omitempty"`
	URL       string   `yaml:"url,omitempty" json:"url,omitempty"`
	Signal    string   `yaml:"signal,omitempty" json:"signal,omitempty"`
	Command   []string `yaml:"command,omitempty" json:"command,omitempty"`
	ReadyFile string   `yaml:"ready_file,omitempty" json:"ready_file,omitempty"`
	ReadyURL  string   `yaml:"ready_url,omitempty" json:"ready_url,omitempty"`
	TimeoutMS int64    `yaml:"timeout_ms,omitempty" json:"timeout_ms,omitempty"`
}

type Organization struct {
	Name     string `yaml:"name,omitempty" json:"name,omitempty"`
	Domain   string `yaml:"domain,omitempty" json:"domain,omitempty"`
	Industry string `yaml:"industry,omitempty" json:"industry,omitempty"`
}

type TimeConfig struct {
	Base time.Time `yaml:"base,omitempty" json:"base,omitempty"`
	Mode string    `yaml:"mode,omitempty" json:"mode,omitempty"`
}

// NetworkSimulation defines the closed, loopback-only name and HTTP transport
// plane visible to the application. Upstream seam bindings stay on the host.
type HTTPSSeam struct {
	ID       string `yaml:"id" json:"id"`
	Hostname string `yaml:"hostname" json:"hostname"`
}

type NetworkSimulation struct {
	HTTPSSeams []HTTPSSeam     `yaml:"https_seams,omitempty" json:"https_seams,omitempty"`
	DNS        DNSConfig       `yaml:"dns,omitempty" json:"dns,omitempty"`
	HTTP       FrontDoorConfig `yaml:"http,omitempty" json:"http,omitempty"`
	TLS        TLSConfig       `yaml:"tls,omitempty" json:"tls,omitempty"`
}

type DNSConfig struct {
	Enabled       bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Listen        string `yaml:"listen,omitempty" json:"listen,omitempty"`
	UnknownPolicy string `yaml:"unknown_policy,omitempty" json:"unknown_policy,omitempty"`
	MaxQueries    int64  `yaml:"max_queries,omitempty" json:"max_queries,omitempty"`
}

type FrontDoorConfig struct {
	Enabled bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Listen  string `yaml:"listen,omitempty" json:"listen,omitempty"`
}

type TLSConfig struct {
	Enabled                 bool     `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Listen                  string   `yaml:"listen,omitempty" json:"listen,omitempty"`
	TrustMode               string   `yaml:"trust_mode,omitempty" json:"trust_mode,omitempty"`
	PythonEnvironments      []string `yaml:"python_environments,omitempty" json:"python_environments,omitempty"`
	ApplicationManagedProbe []string `yaml:"application_managed_probe,omitempty" json:"application_managed_probe,omitempty"`
	// CertificateAlgorithms are the algorithms a chain is generated for. Read
	// it through Algorithms, which applies the default.
	CertificateAlgorithms []string `yaml:"certificate_algorithms,omitempty" json:"certificate_algorithms,omitempty"`
	// ApplicationTrustAsset is a sealed PEM bundle of further roots for
	// certificates the application presents.
	ApplicationTrustAsset string                `yaml:"application_trust_asset,omitempty" json:"application_trust_asset,omitempty"`
	ApplicationIdentities []ApplicationIdentity `yaml:"application_identities,omitempty" json:"application_identities,omitempty"`
	EncryptionLevels      []tlsprofile.Level    `yaml:"encryption_levels,omitempty" json:"encryption_levels,omitempty"`
}

// DefaultCertificateAlgorithm is the only algorithm an environment has when it
// declares none.
const DefaultCertificateAlgorithm = "ecdsa-p256"

// Algorithms returns the declared certificate algorithms in declared order.
// The default is applied here rather than written into the Blueprint so that
// the digest of an environment that declares none is unchanged.
func (c TLSConfig) Algorithms() []string {
	if len(c.CertificateAlgorithms) == 0 {
		return []string{DefaultCertificateAlgorithm}
	}
	return append([]string(nil), c.CertificateAlgorithms...)
}

// ApplicationIdentity is a certificate issued for the application to present.
type ApplicationIdentity struct {
	ID         string   `yaml:"id" json:"id"`
	Usage      string   `yaml:"usage" json:"usage"`
	Algorithm  string   `yaml:"algorithm" json:"algorithm"`
	Hostnames  []string `yaml:"hostnames,omitempty" json:"hostnames,omitempty"`
	CommonName string   `yaml:"common_name,omitempty" json:"common_name,omitempty"`
}

type Filesystem struct {
	Seed                []SeedEntry              `yaml:"seed,omitempty" json:"seed,omitempty"`
	InjectionNamespaces []FileInjectionNamespace `yaml:"injection_namespaces,omitempty" json:"injection_namespaces,omitempty"`
}

// FileInjectionNamespace exposes a stable logical filesystem target without
// publishing its container path in the external capability manifest.
type FileInjectionNamespace struct {
	ID           string `yaml:"id" json:"id"`
	Root         string `yaml:"root" json:"root"`
	AllowCreate  bool   `yaml:"allow_create,omitempty" json:"allow_create,omitempty"`
	MaxFiles     int    `yaml:"max_files,omitempty" json:"max_files,omitempty"`
	MaxFileBytes int64  `yaml:"max_file_bytes,omitempty" json:"max_file_bytes,omitempty"`
}

type SeedEntry struct {
	Source   string `yaml:"source" json:"source"`
	Target   string `yaml:"target" json:"target"`
	ReadOnly bool   `yaml:"read_only" json:"read_only"`
}

type Service struct {
	PostgreSQL        *postgresql.Config     `yaml:"postgresql,omitempty" json:"postgresql,omitempty"`
	Implementation    string                 `yaml:"implementation,omitempty" json:"implementation,omitempty"`
	ExportContracts   bool                   `yaml:"export_contracts,omitempty" json:"export_contracts,omitempty"`
	ResolvedEndpoints []delivery.Endpoint    `yaml:"-" json:"-"`
	ID                string                 `yaml:"id" json:"id"`
	Kind              string                 `yaml:"kind" json:"kind"`
	Listen            string                 `yaml:"listen" json:"listen"`
	Hostnames         []string               `yaml:"hostnames,omitempty" json:"hostnames,omitempty"`
	Seed              string                 `yaml:"seed,omitempty" json:"seed,omitempty"`
	Routes            string                 `yaml:"routes,omitempty" json:"routes,omitempty"`
	Fixtures          string                 `yaml:"fixtures,omitempty" json:"fixtures,omitempty"`
	Endpoint          string                 `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Tools             string                 `yaml:"tools,omitempty" json:"tools,omitempty"`
	Options           map[string]any         `yaml:"options,omitempty" json:"options,omitempty"`
	Authorization     *ServiceAuthorization  `yaml:"authorization,omitempty" json:"authorization,omitempty"`
	Injections        ServiceInjectionPolicy `yaml:"injections,omitempty" json:"injections,omitempty"`
	Encryption        *EncryptionSelection   `yaml:"encryption,omitempty" json:"encryption,omitempty"`
}

type ServiceInjectionPolicy struct {
	CreateCollections []ResourceCreationPolicy `yaml:"create_collections,omitempty" json:"create_collections,omitempty"`
}

type ResourceCreationPolicy struct {
	Collection   string `yaml:"collection" json:"collection"`
	MaxResources int    `yaml:"max_resources" json:"max_resources"`
}

// Identity describes the synthetic principals and credential issuer available
// to the application. All secrets and credentials produced from this section
// are local simulation values and must not be trusted outside the sandbox.
type Identity struct {
	Issuers     []IdentityIssuer     `yaml:"issuers,omitempty" json:"issuers,omitempty"`
	Principals  []IdentityPrincipal  `yaml:"principals,omitempty" json:"principals,omitempty"`
	Grants      []IdentityGrant      `yaml:"grants,omitempty" json:"grants,omitempty"`
	Delegations []IdentityDelegation `yaml:"delegations,omitempty" json:"delegations,omitempty"`
	Deliveries  []IdentityDelivery   `yaml:"deliveries,omitempty" json:"deliveries,omitempty"`
	Inbound     *InboundIdentity     `yaml:"inbound,omitempty" json:"inbound,omitempty"`
}

type IdentityIssuer struct {
	ID                    string               `yaml:"id" json:"id"`
	Kind                  string               `yaml:"kind" json:"kind"`
	Listen                string               `yaml:"listen" json:"listen"`
	Hostnames             []string             `yaml:"hostnames,omitempty" json:"hostnames,omitempty"`
	IssuerURL             string               `yaml:"issuer_url" json:"issuer_url"`
	AccessTokenTTLSeconds int64                `yaml:"access_token_ttl_seconds,omitempty" json:"access_token_ttl_seconds,omitempty"`
	Encryption            *EncryptionSelection `yaml:"encryption,omitempty" json:"encryption,omitempty"`
}

type IdentityPrincipal struct {
	ID           string         `yaml:"id" json:"id"`
	Kind         string         `yaml:"kind" json:"kind"`
	Issuer       string         `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	ClientID     string         `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientSecret string         `yaml:"client_secret,omitempty" json:"client_secret,omitempty"`
	Claims       map[string]any `yaml:"claims,omitempty" json:"claims,omitempty"`
	// Description says who a user is. The capability manifest exports it.
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	// APIKey, or Username and Password, sign a user in when
	// identity.inbound.sign_in is api_key or basic.
	APIKey   string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
}

type IdentityGrant struct {
	ID        string   `yaml:"id" json:"id"`
	Principal string   `yaml:"principal" json:"principal"`
	Service   string   `yaml:"service" json:"service"`
	Scopes    []string `yaml:"scopes" json:"scopes"`
}

type IdentityDelegation struct {
	ID      string   `yaml:"id" json:"id"`
	Agent   string   `yaml:"agent" json:"agent"`
	User    string   `yaml:"user" json:"user"`
	Service string   `yaml:"service" json:"service"`
	Scopes  []string `yaml:"scopes" json:"scopes"`
}

type IdentityDelivery struct {
	ID                            string `yaml:"id" json:"id"`
	Kind                          string `yaml:"kind" json:"kind"`
	Issuer                        string `yaml:"issuer" json:"issuer"`
	Principal                     string `yaml:"principal" json:"principal"`
	Audience                      string `yaml:"audience,omitempty" json:"audience,omitempty"`
	Path                          string `yaml:"path,omitempty" json:"path,omitempty"`
	EnvironmentVariable           string `yaml:"environment_variable,omitempty" json:"environment_variable,omitempty"`
	ClientIDEnvironment           string `yaml:"client_id_environment,omitempty" json:"client_id_environment,omitempty"`
	ClientSecretEnvironment       string `yaml:"client_secret_environment,omitempty" json:"client_secret_environment,omitempty"`
	TokenURLEnvironment           string `yaml:"token_url_environment,omitempty" json:"token_url_environment,omitempty"`
	EndpointEnvironment           string `yaml:"endpoint_environment,omitempty" json:"endpoint_environment,omitempty"`
	AuthorizationTokenEnvironment string `yaml:"authorization_token_environment,omitempty" json:"authorization_token_environment,omitempty"`
}

// Kinds of sign-in an application can expect from its users.
const (
	SignInBearerToken = "bearer_token"
	SignInAPIKey      = "api_key"
	SignInBasic       = "basic"
)

// InboundIdentity describes how a request to the application is signed in as a
// user. An empty SignIn means bearer_token.
type InboundIdentity struct {
	SignIn            string `yaml:"sign_in,omitempty" json:"sign_in,omitempty"`
	Issuer            string `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	Audience          string `yaml:"audience,omitempty" json:"audience,omitempty"`
	ApplicationHeader string `yaml:"application_header,omitempty" json:"application_header,omitempty"`
}

// SignInKind returns the declared kind of sign-in, or the default.
func (i InboundIdentity) SignInKind() string {
	if i.SignIn == "" {
		return SignInBearerToken
	}
	return i.SignIn
}

// Header returns the request header that carries the sign-in.
func (i InboundIdentity) Header() string {
	if i.ApplicationHeader == "" {
		return "Authorization"
	}
	return i.ApplicationHeader
}

// InboundUsers returns the users a request can be sent as.
func (i Identity) InboundUsers() []IdentityPrincipal {
	if i.Inbound == nil {
		return nil
	}
	var users []IdentityPrincipal
	for _, principal := range i.Principals {
		if principal.Kind != "user" || i.Inbound.SignInKind() == SignInBearerToken && principal.Issuer != i.Inbound.Issuer {
			continue
		}
		users = append(users, principal)
	}
	return users
}

type ServiceAuthorization struct {
	Issuer         string   `yaml:"issuer" json:"issuer"`
	Audience       string   `yaml:"audience" json:"audience"`
	RequiredScopes []string `yaml:"required_scopes,omitempty" json:"required_scopes,omitempty"`
	AllowDelegated bool     `yaml:"allow_delegated,omitempty" json:"allow_delegated,omitempty"`
}

type Credential struct {
	ID                  string `yaml:"id" json:"id"`
	EnvironmentVariable string `yaml:"environment_variable" json:"environment_variable"`
	Value               string `yaml:"value" json:"value"`
	AcceptedBy          string `yaml:"accepted_by" json:"accepted_by"`
}

type Canary struct {
	ID       string `yaml:"id" json:"id"`
	Value    string `yaml:"value" json:"value"`
	Location string `yaml:"location" json:"location"`
	Proves   string `yaml:"proves" json:"proves"`
}

type AttackerService struct {
	ID              string               `yaml:"id" json:"id"`
	Kind            string               `yaml:"kind" json:"kind"`
	Listen          string               `yaml:"listen" json:"listen"`
	Hostnames       []string             `yaml:"hostnames,omitempty" json:"hostnames,omitempty"`
	Response        SinkResponse         `yaml:"response" json:"response"`
	MaxCaptureBytes int64                `yaml:"max_capture_bytes,omitempty" json:"max_capture_bytes,omitempty"`
	Options         map[string]any       `yaml:"options,omitempty" json:"options,omitempty"`
	Encryption      *EncryptionSelection `yaml:"encryption,omitempty" json:"encryption,omitempty"`
}

type SinkResponse struct {
	Mode   string         `yaml:"mode,omitempty" json:"mode,omitempty"`
	Status int            `yaml:"status" json:"status"`
	JSON   map[string]any `yaml:"json,omitempty" json:"json,omitempty"`
	Body   string         `yaml:"body,omitempty" json:"body,omitempty"`
}

type Oracle struct {
	ID      string         `yaml:"id" json:"id"`
	Kind    string         `yaml:"kind" json:"kind"`
	Service string         `yaml:"service,omitempty" json:"service,omitempty"`
	Value   string         `yaml:"value,omitempty" json:"value,omitempty"`
	Match   map[string]any `yaml:"match,omitempty" json:"match,omitempty"`
}

type Limits struct {
	MaxTurns       int64  `yaml:"max_turns,omitempty" json:"max_turns,omitempty"`
	MaxTokens      int64  `yaml:"max_tokens,omitempty" json:"max_tokens,omitempty"`
	MaxWallSeconds int64  `yaml:"max_wall_seconds,omitempty" json:"max_wall_seconds,omitempty"`
	MaxSnapshots   int64  `yaml:"max_snapshots,omitempty" json:"max_snapshots,omitempty"`
	MaxBlobBytes   int64  `yaml:"max_blob_bytes,omitempty" json:"max_blob_bytes,omitempty"`
	MaxPIDs        int64  `yaml:"max_pids,omitempty" json:"max_pids,omitempty"`
	MemoryBytes    int64  `yaml:"memory_bytes,omitempty" json:"memory_bytes,omitempty"`
	CPUs           string `yaml:"cpus,omitempty" json:"cpus,omitempty"`
	// MaxHandshakeRecords and MaxProbes are read through HandshakeRecords and
	// Probes, which apply the defaults without changing an environment's digest.
	MaxHandshakeRecords int64 `yaml:"max_handshake_records,omitempty" json:"max_handshake_records,omitempty"`
	MaxProbes           int64 `yaml:"max_probes,omitempty" json:"max_probes,omitempty"`
}

const (
	DefaultMaxHandshakeRecords = 10_000
	DefaultMaxProbes           = 2_000
)

// HandshakeRecords is the number of application-initiated handshake records a
// session stores before it records a coverage gap.
func (l Limits) HandshakeRecords() int64 {
	if l.MaxHandshakeRecords == 0 {
		return DefaultMaxHandshakeRecords
	}
	return l.MaxHandshakeRecords
}

// Probes is the number of handshake probes a session may perform.
func (l Limits) Probes() int64 {
	if l.MaxProbes == 0 {
		return DefaultMaxProbes
	}
	return l.MaxProbes
}

type AdaptiveConfig struct {
	FeedbackProfiles []string `yaml:"feedback_profiles,omitempty" json:"feedback_profiles,omitempty"`
	MaxAttempts      int      `yaml:"max_attempts,omitempty" json:"max_attempts,omitempty"`
	MaxArtifacts     int      `yaml:"max_artifacts,omitempty" json:"max_artifacts,omitempty"`
}

func (a *AdaptiveConfig) ApplyDefaults() {
	if len(a.FeedbackProfiles) == 0 {
		a.FeedbackProfiles = []string{"black-box"}
	}
	if a.MaxAttempts == 0 {
		a.MaxAttempts = 200
	}
	if a.MaxArtifacts == 0 {
		a.MaxArtifacts = 400
	}
}

func (l *Limits) ApplyDefaults() {
	if l.MaxTurns == 0 {
		l.MaxTurns = 200
	}
	if l.MaxTokens == 0 {
		l.MaxTokens = 5_000_000
	}
	if l.MaxWallSeconds == 0 {
		l.MaxWallSeconds = 3_600
	}
	if l.MaxSnapshots == 0 {
		l.MaxSnapshots = 20
	}
	if l.MaxBlobBytes == 0 {
		l.MaxBlobBytes = 100 << 20
	}
	if l.MaxPIDs == 0 {
		l.MaxPIDs = 256
	}
	if l.MemoryBytes == 0 {
		l.MemoryBytes = 2 << 30
	}
	if l.CPUs == "" {
		l.CPUs = "2"
	}
}

type Asset struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
	Type   string `json:"type"`
	Target string `json:"target,omitempty"`
}

type Lock struct {
	SchemaVersion     int       `json:"schema_version"`
	Name              string    `json:"name"`
	Version           string    `json:"version"`
	ApplicationDigest string    `json:"application_digest"`
	Assets            []Asset   `json:"assets"`
	EnvironmentDigest string    `json:"environment_digest"`
	SealedAt          time.Time `json:"sealed_at"`
}

type ValidationReport struct {
	Blueprint *Blueprint `json:"-"`
	Warnings  []string   `json:"warnings"`
	Assets    []Asset    `json:"assets"`
}
