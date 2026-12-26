package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"execution-substrate/es/internal/runlimit"
	"execution-substrate/internal/callerallowlist"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/contracts/runtimeconfig"
	"execution-substrate/internal/knownkeys"
	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/timeoutlimit"
)

type Config struct {
	HTTP              HTTPConfig              `json:"http"`
	TLS               TLSConfig               `json:"tls"`
	Security          SecurityConfig          `json:"security"`
	Authorization     AuthorizationConfig     `json:"authorization"`
	Dependencies      DependenciesConfig      `json:"dependencies"`
	AdmissionPolicy   *AdmissionPolicyConfig  `json:"admission_policy,omitempty"`
	RuntimeConfig     RuntimeConfigConfig     `json:"runtime_config"`
	Verification      VerificationConfig      `json:"verification"`
	WorkloadVaultAuth WorkloadVaultAuthConfig `json:"workload_vault_auth"`
	Nomad             NomadConfig             `json:"nomad,omitempty"`
	Execution         ExecutionConfig         `json:"execution,omitempty"`
	// State names the folder of ES's installation database, which holds the
	// trust floor (.docs/system_overview/configuration.md, "state"). The
	// loader accepts a config without it; ES does not start without it.
	State StateConfig `json:"state,omitempty"`
	// SystemCABundleFile is no field of es.json: Load takes it from
	// SSL_CERT_FILE in ES's own environment. When it is set, ES reads the
	// system's CAs for the TLS bundle of its runs from that file, and not
	// from the usual files below /etc (es/admission, readSystemCABundle).
	SystemCABundleFile string `json:"-"`
}

type StateConfig struct {
	// Dir is the absolute path of a folder that ES's user owns and that
	// neither its group nor others can enter. `es state init` makes the
	// installation database in it.
	Dir string `json:"dir"`
}

type HTTPConfig struct {
	BindAddress            string `json:"bind_address"`
	Port                   int    `json:"port"`
	ReadTimeoutSeconds     int    `json:"read_timeout_seconds"`
	WriteTimeoutSeconds    int    `json:"write_timeout_seconds"`
	ShutdownTimeoutSeconds int    `json:"shutdown_timeout_seconds"`
}

type TLSConfig struct {
	CertFile     string `json:"cert_file"`
	KeyFile      string `json:"key_file"`
	ClientCAFile string `json:"client_ca_file"`
}

type SecurityConfig struct {
	BootstrapIssuerCommonName string `json:"bootstrap_issuer_common_name"`
	// NamespaceIssuers binds caller path namespaces to the client CA that
	// may vouch for them, and each such CA to its namespace. See
	// internal/callerauth.NamespaceIssuer. Empty means no binding.
	NamespaceIssuers []callerauth.NamespaceIssuerConfig `json:"namespace_issuers,omitempty"`
}

// ParsedNamespaceIssuers returns security.namespace_issuers in the form the
// caller authenticator applies, or the reason the list is refused.
func (c SecurityConfig) ParsedNamespaceIssuers() ([]callerauth.NamespaceIssuer, error) {
	return callerauth.ParseNamespaceIssuers("security.namespace_issuers", c.NamespaceIssuers)
}

type AuthorizationConfig struct {
	AllowedSPIFFEPathPrefixes []string `json:"allowed_spiffe_path_prefixes"`
}

type DependenciesConfig struct {
	ArtifactRegistry    DependencyConfig `json:"artifact_registry"`
	ExecutionGovernance DependencyConfig `json:"execution_governance"`
}

type RuntimeConfigConfig struct {
	WorkloadZoneVaultConfigRef runtimeconfig.WorkloadZoneVaultConfigRef `json:"workload_zone_vault_config_ref"`
}

type DependencyConfig struct {
	BaseURL        string `json:"base_url"`
	ServerName     string `json:"server_name"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	RootCAFile     string `json:"root_ca_file"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

type AdmissionPolicyConfig struct {
	ConfiguredStaticScriptLiteralDeny *ConfiguredStaticScriptLiteralDenyPolicyConfig `json:"configured_static_script_literal_deny,omitempty"`
	WorkloadGrants                    *WorkloadGrantsConfig                          `json:"workload_grants,omitempty"`
}

type ConfiguredStaticScriptLiteralDenyPolicyMode string

const (
	ConfiguredStaticScriptLiteralDenyModeDisabled ConfiguredStaticScriptLiteralDenyPolicyMode = "disabled"
	ConfiguredStaticScriptLiteralDenyModeEnforce  ConfiguredStaticScriptLiteralDenyPolicyMode = "enforce"
)

type ConfiguredStaticScriptLiteralDenyInputClass string

const (
	ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText ConfiguredStaticScriptLiteralDenyInputClass = "static_script_payload_text"
)

const (
	maxConfiguredStaticScriptLiteralDenyEntries      = 32
	maxConfiguredStaticScriptLiteralDenyLiteralBytes = 256
	maxConfiguredStaticScriptLiteralDenyEntryIDBytes = 64
)

type ConfiguredStaticScriptLiteralDenyPolicyConfig struct {
	Mode    ConfiguredStaticScriptLiteralDenyPolicyMode    `json:"mode"`
	Entries []ConfiguredStaticScriptLiteralDenyEntryConfig `json:"entries,omitempty"`
}

type ConfiguredStaticScriptLiteralDenyEntryConfig struct {
	ID         string                                      `json:"id"`
	InputClass ConfiguredStaticScriptLiteralDenyInputClass `json:"input_class"`
	Literal    string                                      `json:"literal"`
}

// MaxEGSAndNomadTimeoutSeconds bounds
// dependencies.execution_governance.timeout_seconds plus
// nomad.timeout_seconds when ES submits. A Submit judges its artifacts a last
// time under a fresh trust read immediately before it sends the job to Nomad.
// An answer under the old lists comes from the EGS process a restart ends, so
// that read started before the restart and ends within the EGS timeout, and
// the Nomad request after it within the Nomad timeout: a run admitted under a
// revoked list reaches Nomad at most this long after EGS is active again with
// the new list. Nomad can still commit a request ES gave up on for as long as
// it is slow, with no limit of its own. The revocation runbook waits two
// minutes for ES's waits before it lists the runs to cancel, and lists them
// again after Nomad was slow or did not answer.
const MaxEGSAndNomadTimeoutSeconds = 60

type NomadConfig struct {
	// BaseURL is Nomad's HTTPS API on loopback: https://<loopback IP>:<port>.
	// ES dials exactly this address and uses no proxy.
	BaseURL string `json:"base_url"`
	// ServerName is the DNS name in Nomad's HTTPS server certificate that ES
	// verifies, for example server.global.nomad.
	ServerName string `json:"server_name"`
	// RootCAFile names the PEM file of the CA that issued Nomad's HTTPS
	// server certificate.
	RootCAFile string `json:"root_ca_file"`
	// ServerSPKISHA256 is the lowercase hex SHA-256 of the server
	// certificate's SubjectPublicKeyInfo. ES refuses a Nomad that presents
	// any other key, even one the CA signed.
	ServerSPKISHA256 string `json:"server_spki_sha256"`
	Datacenter       string `json:"datacenter"`
	TimeoutSeconds   int    `json:"timeout_seconds"`
	// TokenFile names the file that holds ES's Nomad ACL client token (the
	// token's SecretID). ES reads it once at startup and sends it on every
	// Nomad request. The token itself never appears in this config.
	TokenFile string `json:"token_file"`
}

type ExecutionConfig struct {
	StagingRootDir             string                   `json:"staging_root_dir"`
	ResultsRootDir             string                   `json:"results_root_dir"`
	RetainedResultAuth         RetainedResultAuthConfig `json:"retained_result_auth"`
	BaseImage                  string                   `json:"base_image"`
	RuntimeIdentityTmpfsSize   int64                    `json:"runtime_identity_tmpfs_size,omitempty"`
	RuntimeSupportBinary       string                   `json:"runtime_support_binary,omitempty"`
	SPIREWorkloadAPISocketPath string                   `json:"spire_workload_api_socket_path,omitempty"`
	RuntimeProfiles            RuntimeProfilesConfig    `json:"runtime_profiles,omitempty"`
}

type RetainedResultAuthConfig struct {
	StoreID string `json:"store_id"`
	KeyID   string `json:"key_id"`
	KeyFile string `json:"key_file"`
}

type RuntimeProfilesConfig struct {
	ControlPlaneNormalShell ControlPlaneNormalShellProfileConfig `json:"control_plane_normal_shell,omitempty"`
	Agent                   AgentRuntimeProfileConfig            `json:"agent,omitempty"`
}

type ControlPlaneNormalShellProfileConfig struct {
	Enabled                    bool   `json:"enabled"`
	Image                      string `json:"image,omitempty"`
	CodexCLIPath               string `json:"codex_cli_path,omitempty"`
	CredentialVaultSecretPath  string `json:"credential_vault_secret_path,omitempty"`
	CredentialVaultSecretField string `json:"credential_vault_secret_field,omitempty"`
}

// AgentRuntimeProfileConfig is execution.runtime_profiles.agent: the image
// and the owner's limits of the agent runtime profile
// (.docs/execution_lifecycle/contracts.md, section 6, agent runtime
// profile). A run that asks for no time, CPU or memory gets the maximum, and
// ES refuses a run that asks for more. Every run gets MaxProcesses.
type AgentRuntimeProfileConfig struct {
	Enabled bool `json:"enabled"`
	// Image names the image by its content: <name>@sha256:<64 lowercase hex
	// digits>, without a tag.
	Image string `json:"image,omitempty"`
	// MaxTimeoutSeconds is the longest time a run may take.
	MaxTimeoutSeconds int `json:"max_timeout_seconds,omitempty"`
	// MaxCPU is the most CPU a run may have, in Nomad's MHz.
	MaxCPU int `json:"max_cpu,omitempty"`
	// MaxMemoryMB is the most memory a run may have, in MiB.
	MaxMemoryMB int `json:"max_memory_mb,omitempty"`
	// MaxProcesses is the most processes and threads a run may have at a
	// time.
	MaxProcesses int `json:"max_processes,omitempty"`
}

const (
	// MaximumRunLimit is the largest number ES takes for a run's time in
	// seconds, its CPU in MHz or its memory in MiB, in a request on any
	// runtime profile and as an owner's maximum. The private keyed submit
	// path holds its requests to the same number.
	MaximumRunLimit = runlimit.Maximum

	// MinimumAgentCPU is the least CPU an agent run may have, in Nomad's
	// MHz. Docker refuses a container whose hard CPU limit is less than 1
	// percent of one CPU, which 100 MHz is above on every CPU up to 10 GHz.
	MinimumAgentCPU = 100

	minimumAgentMaxMemoryMB       = 64
	minimumAgentMaxProcesses      = 32
	maximumAgentMaxProcesses      = 32768
	maximumAgentMaxTimeoutSeconds = 24 * 60 * 60

	defaultRuntimeIdentityTmpfsSizeBytes int64 = 1 << 20
	maxRuntimeIdentityTmpfsSizeBytes     int64 = 8 << 20
)

type VerificationConfig struct {
	TrustModel              SignerVerifierConfig `json:"trust_model"`
	Provenance              SignerVerifierConfig `json:"provenance"`
	DerivationAttestation   SignerVerifierConfig `json:"derivation_attestation"`
	WorkloadIdentityBinding SignerVerifierConfig `json:"workload_identity_binding"`
}

type SignerVerifierConfig struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"key_id"`
	PublicKeyHex string `json:"public_key_hex"`
}

type WorkloadVaultAuthMode string

const (
	WorkloadVaultAuthModeVaultIdentityJWT WorkloadVaultAuthMode = "vault_identity_jwt"
)

type WorkloadVaultAuthConfig struct {
	DefaultMode WorkloadVaultAuthMode `json:"default_mode"`
}

type ResolvedWorkloadVaultAuthPlan struct {
	Mode        WorkloadVaultAuthMode
	Address     string
	AuthMount   string
	AuthRole    string
	JWTAudience string
	CABundlePEM string
}

func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, fmt.Errorf("config path is required")
	}

	document, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}

	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Config{}, fmt.Errorf("decode config: trailing data after first JSON document")
	}
	if err := refuseAmbiguousKeys(document, cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}

	cfg.SystemCABundleFile = strings.TrimSpace(os.Getenv("SSL_CERT_FILE"))

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.HTTP.BindAddress) == "" {
		return fmt.Errorf("http.bind_address is required")
	}
	if c.HTTP.Port < 0 || c.HTTP.Port > 65535 {
		return fmt.Errorf("http.port must be between 0 and 65535")
	}
	if err := timeoutlimit.Check("http.read_timeout_seconds", c.HTTP.ReadTimeoutSeconds); err != nil {
		return err
	}
	if err := timeoutlimit.Check("http.write_timeout_seconds", c.HTTP.WriteTimeoutSeconds); err != nil {
		return err
	}
	if err := timeoutlimit.Check("http.shutdown_timeout_seconds", c.HTTP.ShutdownTimeoutSeconds); err != nil {
		return err
	}

	if strings.TrimSpace(c.TLS.CertFile) == "" {
		return fmt.Errorf("tls.cert_file is required")
	}
	if strings.TrimSpace(c.TLS.KeyFile) == "" {
		return fmt.Errorf("tls.key_file is required")
	}
	if strings.TrimSpace(c.TLS.ClientCAFile) == "" {
		return fmt.Errorf("tls.client_ca_file is required")
	}

	if strings.TrimSpace(c.Security.BootstrapIssuerCommonName) == "" {
		return fmt.Errorf("security.bootstrap_issuer_common_name is required")
	}
	if _, err := c.Security.ParsedNamespaceIssuers(); err != nil {
		return err
	}
	if err := c.Authorization.Validate("authorization"); err != nil {
		return err
	}

	if err := c.Dependencies.ArtifactRegistry.Validate("dependencies.artifact_registry"); err != nil {
		return err
	}
	if err := c.Dependencies.ExecutionGovernance.validateFields("dependencies.execution_governance"); err != nil {
		return err
	}
	if c.AdmissionPolicy != nil {
		if err := c.AdmissionPolicy.Validate(); err != nil {
			return err
		}
	}
	if err := c.RuntimeConfig.Validate(); err != nil {
		return err
	}

	if err := c.Verification.TrustModel.Validate("verification.trust_model"); err != nil {
		return err
	}
	if err := c.Verification.Provenance.Validate("verification.provenance"); err != nil {
		return err
	}
	if err := c.Verification.DerivationAttestation.Validate("verification.derivation_attestation"); err != nil {
		return err
	}
	if err := c.Verification.WorkloadIdentityBinding.Validate("verification.workload_identity_binding"); err != nil {
		return err
	}
	if c.AdmissionPolicy != nil && c.AdmissionPolicy.WorkloadGrants != nil {
		if err := c.AdmissionPolicy.WorkloadGrants.validateAgainstConfig("admission_policy.workload_grants", c.Verification.Provenance.KeyID, c.Authorization.AllowedSPIFFEPathPrefixes); err != nil {
			return err
		}
	}

	if err := c.WorkloadVaultAuth.Validate(); err != nil {
		return err
	}
	if c.SubmitConfigured() {
		if err := c.Nomad.Validate("nomad"); err != nil {
			return err
		}
		// Both timeouts are above 0 here, so the cap minus the EGS timeout
		// cannot wrap around an int, where their sum can; add them as uint64.
		// The limit keeps ES's last trust read and the Nomad request within
		// the revocation runbook's two-minute wait.
		if c.Nomad.TimeoutSeconds > MaxEGSAndNomadTimeoutSeconds-c.Dependencies.ExecutionGovernance.TimeoutSeconds {
			egsAndNomadTimeout := uint64(c.Dependencies.ExecutionGovernance.TimeoutSeconds) + uint64(c.Nomad.TimeoutSeconds)
			return fmt.Errorf("dependencies.execution_governance.timeout_seconds plus nomad.timeout_seconds is %d, above the limit of %d: lower one of them", egsAndNomadTimeout, MaxEGSAndNomadTimeoutSeconds)
		}
		if err := c.Execution.Validate("execution"); err != nil {
			return err
		}
	} else if field := c.submitOnlyFieldSet(); field != "" {
		return fmt.Errorf("%s is set, but submit is not configured: configure submit, or remove the field", field)
	}
	// The EGS and Nomad timeout sum rule above runs first, so a submit
	// configuration above both limits gets that rule's refusal.
	if err := c.Dependencies.ExecutionGovernance.validateTimeoutLimit("dependencies.execution_governance"); err != nil {
		return err
	}
	if err := c.State.Validate("state"); err != nil {
		return err
	}
	if c.SubmitConfigured() {
		if c.Nomad.TokenFile == c.Execution.RetainedResultAuth.KeyFile {
			return fmt.Errorf("nomad.token_file must differ from execution.retained_result_auth.key_file")
		}
		return c.validatePlacement()
	}
	return nil
}

// TrustedPaths are the paths of c that ES holds to the parent-folder rule
// when it starts (internal/pathtrust): each file and folder of es.json that
// is a secret, a trust anchor, state or code ES runs, and the CA file that
// its environment names. Three paths are not here: state.dir, which
// es/controlstate holds to the same rule and more each time it opens the
// database, the SPIRE socket, which ES does not open but mounts into every
// run with an identity, and the config file itself, which cmd/es checks.
func (c Config) TrustedPaths() []pathtrust.Path {
	paths := []pathtrust.Path{
		{Name: "tls.cert_file", Value: c.TLS.CertFile},
		{Name: "tls.key_file", Value: c.TLS.KeyFile},
		{Name: "tls.client_ca_file", Value: c.TLS.ClientCAFile},
		{Name: "dependencies.artifact_registry.client_cert_file", Value: c.Dependencies.ArtifactRegistry.ClientCertFile},
		{Name: "dependencies.artifact_registry.client_key_file", Value: c.Dependencies.ArtifactRegistry.ClientKeyFile},
		{Name: "dependencies.artifact_registry.root_ca_file", Value: c.Dependencies.ArtifactRegistry.RootCAFile},
		{Name: "dependencies.execution_governance.client_cert_file", Value: c.Dependencies.ExecutionGovernance.ClientCertFile},
		{Name: "dependencies.execution_governance.client_key_file", Value: c.Dependencies.ExecutionGovernance.ClientKeyFile},
		{Name: "dependencies.execution_governance.root_ca_file", Value: c.Dependencies.ExecutionGovernance.RootCAFile},
	}
	if !c.SubmitConfigured() {
		return paths
	}
	if c.SystemCABundleFile != "" {
		paths = append(paths, pathtrust.Path{Name: "environment variable SSL_CERT_FILE", Value: c.SystemCABundleFile})
	}
	return append(paths,
		pathtrust.Path{Name: "nomad.root_ca_file", Value: c.Nomad.RootCAFile},
		pathtrust.Path{Name: "nomad.token_file", Value: c.Nomad.TokenFile},
		pathtrust.Path{Name: "execution.retained_result_auth.key_file", Value: c.Execution.RetainedResultAuth.KeyFile},
		pathtrust.Path{Name: "execution.runtime_support_binary", Value: c.Execution.RuntimeSupportBinary},
		pathtrust.Path{Name: "execution.staging_root_dir", Value: cleanRoot(c.Execution.StagingRootDir), Folder: true, MadeAtStart: true},
		pathtrust.Path{Name: "execution.results_root_dir", Value: cleanRoot(c.Execution.ResultsRootDir), Folder: true, MadeAtStart: true},
	)
}

// CheckTrustedPaths holds the paths of c that ES trusts to the
// parent-folder rule, in their order, before ES opens any of them
// (internal/pathtrust). It only looks: it makes no folder or file, takes no
// lock, opens no database and contacts nothing. The config checker calls it
// too, so both apply the same rule to the same paths.
func (c Config) CheckTrustedPaths() error {
	return pathtrust.Service("ES").Check(c.TrustedPaths()...)
}

// CheckTrustedPathsWithMadeAtStart holds the paths of c to the same rule as
// CheckTrustedPaths, except that each named trusted path may be missing when
// the service tool that checks a config it is about to write makes it first;
// the folders above that path are still held to the rule. A name that is not
// a trusted path of c is refused. ES's own start never calls this.
func (c Config) CheckTrustedPathsWithMadeAtStart(names ...string) error {
	paths := c.TrustedPaths()
	for _, name := range names {
		found := false
		for i := range paths {
			if paths[i].Name == name {
				paths[i].MadeAtStart = true
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%q is not a trusted path of this config", name)
		}
	}
	return pathtrust.Service("ES").Check(paths...)
}

// cleanRoot is an execution root as ES opens it (es/admission,
// planExecutionRoot).
func cleanRoot(root string) string {
	return filepath.Clean(strings.TrimSpace(root))
}

// validatePlacement keeps state.dir and every trusted path but the execution
// roots themselves out of the folders that runs can reach, and those folders
// out of them: the execution roots, which hold what runs read and write, and
// the folder of the SPIRE Workload API socket, which every run with an
// identity mounts. It compares the names of the paths, so an operator names the
// socket by a path with no link in it; the check of the trusted paths refuses
// links in those.
func (c Config) validatePlacement() error {
	reachable := []struct{ name, path string }{
		{"execution.staging_root_dir", cleanRoot(c.Execution.StagingRootDir)},
		{"execution.results_root_dir", cleanRoot(c.Execution.ResultsRootDir)},
		{"the folder of execution.spire_workload_api_socket_path", filepath.Dir(cleanRoot(c.Execution.SPIREWorkloadAPISocketPath))},
	}
	for _, path := range append(c.TrustedPaths(), pathtrust.Path{Name: "state.dir", Value: c.State.Dir}) {
		if path.MadeAtStart {
			continue
		}
		for _, folder := range reachable {
			if pathsOverlap(path.Value, folder.path) {
				return fmt.Errorf("%s must be outside %s, and %s outside it: runs can reach that folder", path.Name, folder.name, folder.name)
			}
		}
	}
	return nil
}

// Validate accepts an empty dir, which the loader allows and ES refuses at
// start (admission.NewService), and otherwise an absolute, clean path.
// Config.validatePlacement checks where it lies.
func (c StateConfig) Validate(field string) error {
	if c.Dir == "" {
		return nil
	}
	if strings.ContainsRune(c.Dir, 0) {
		return fmt.Errorf("%s.dir must not contain a NUL character", field)
	}
	if strings.ContainsFunc(c.Dir, unicode.IsControl) {
		return fmt.Errorf("%s.dir must not contain a control character, such as a line break or a tab", field)
	}
	// encoding/json reads bytes that are not UTF-8, and an escaped lone
	// surrogate such as \udc80, as U+FFFD, while the launcher's host check
	// and Docker would name another folder by them. So U+FFFD is refused,
	// also where the config holds it as itself: ES cannot tell the two
	// apart.
	if strings.ContainsRune(c.Dir, utf8.RuneError) {
		return fmt.Errorf("%s.dir must be valid UTF-8 and must not contain U+FFFD", field)
	}
	if !filepath.IsAbs(c.Dir) || filepath.Clean(c.Dir) != c.Dir {
		return fmt.Errorf("%s.dir must be an absolute path without a trailing slash, \".\" or \"..\"", field)
	}
	return nil
}

func (c AuthorizationConfig) Validate(field string) error {
	return callerallowlist.ValidatePrefixes(field+".allowed_spiffe_path_prefixes", c.AllowedSPIFFEPathPrefixes)
}

func (c RuntimeConfigConfig) Validate() error {
	if err := c.WorkloadZoneVaultConfigRef.Validate(); err != nil {
		return fmt.Errorf("runtime_config.workload_zone_vault_config_ref: %w", err)
	}
	return nil
}

func (c DependencyConfig) Validate(field string) error {
	if err := c.validateFields(field); err != nil {
		return err
	}
	return c.validateTimeoutLimit(field)
}

// validateFields checks the dependency settings other than the one-hour limit
// on timeout_seconds. Config.Validate calls it before the EGS and Nomad
// timeout sum rule, so that rule answers first when both limits are broken.
func (c DependencyConfig) validateFields(field string) error {
	if strings.TrimSpace(c.BaseURL) == "" {
		return fmt.Errorf("%s.base_url is required", field)
	}
	parsed, err := url.Parse(c.BaseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("%s.base_url must be a valid absolute https URL", field)
	}
	if strings.TrimSpace(c.ServerName) == "" {
		return fmt.Errorf("%s.server_name is required", field)
	}
	if strings.TrimSpace(c.ClientCertFile) == "" {
		return fmt.Errorf("%s.client_cert_file is required", field)
	}
	if strings.TrimSpace(c.ClientKeyFile) == "" {
		return fmt.Errorf("%s.client_key_file is required", field)
	}
	if strings.TrimSpace(c.RootCAFile) == "" {
		return fmt.Errorf("%s.root_ca_file is required", field)
	}
	if c.TimeoutSeconds <= 0 {
		return fmt.Errorf("%s.timeout_seconds must be greater than 0", field)
	}
	return nil
}

func (c DependencyConfig) validateTimeoutLimit(field string) error {
	return timeoutlimit.Check(field+".timeout_seconds", c.TimeoutSeconds)
}

func (c AdmissionPolicyConfig) Validate() error {
	if c.ConfiguredStaticScriptLiteralDeny != nil {
		if err := c.ConfiguredStaticScriptLiteralDeny.Validate("admission_policy.configured_static_script_literal_deny"); err != nil {
			return err
		}
	}
	if c.WorkloadGrants != nil {
		if err := c.WorkloadGrants.Validate("admission_policy.workload_grants"); err != nil {
			return err
		}
	}
	return nil
}

func (c ConfiguredStaticScriptLiteralDenyPolicyConfig) Validate(field string) error {
	mode := strings.TrimSpace(string(c.Mode))
	if mode != string(c.Mode) {
		return fmt.Errorf("%s.mode must be disabled or enforce", field)
	}
	switch ConfiguredStaticScriptLiteralDenyPolicyMode(mode) {
	case ConfiguredStaticScriptLiteralDenyModeDisabled, ConfiguredStaticScriptLiteralDenyModeEnforce:
	default:
		return fmt.Errorf("%s.mode must be disabled or enforce", field)
	}

	if len(c.Entries) > maxConfiguredStaticScriptLiteralDenyEntries {
		return fmt.Errorf("%s.entries must not contain more than %d entries", field, maxConfiguredStaticScriptLiteralDenyEntries)
	}
	if ConfiguredStaticScriptLiteralDenyPolicyMode(mode) == ConfiguredStaticScriptLiteralDenyModeEnforce && len(c.Entries) == 0 {
		return fmt.Errorf("%s.entries is required when mode is enforce", field)
	}
	seenIDs := map[string]struct{}{}
	for i, entry := range c.Entries {
		if err := entry.Validate(fmt.Sprintf("%s.entries[%d]", field, i)); err != nil {
			return err
		}
		id := strings.TrimSpace(entry.ID)
		if _, ok := seenIDs[id]; ok {
			return fmt.Errorf("%s.entries[%d].id must be unique", field, i)
		}
		seenIDs[id] = struct{}{}
	}
	return nil
}

func (e ConfiguredStaticScriptLiteralDenyEntryConfig) Validate(field string) error {
	if err := validateConfiguredStaticScriptLiteralDenyEntryID(field+".id", e.ID); err != nil {
		return err
	}
	inputClass := strings.TrimSpace(string(e.InputClass))
	if inputClass != string(e.InputClass) {
		return fmt.Errorf("%s.input_class must be static_script_payload_text", field)
	}
	if ConfiguredStaticScriptLiteralDenyInputClass(inputClass) != ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText {
		return fmt.Errorf("%s.input_class must be static_script_payload_text", field)
	}
	if e.Literal == "" || strings.TrimSpace(e.Literal) == "" {
		return fmt.Errorf("%s.literal must be non-empty printable text", field)
	}
	if len(e.Literal) > maxConfiguredStaticScriptLiteralDenyLiteralBytes {
		return fmt.Errorf("%s.literal must not exceed %d bytes", field, maxConfiguredStaticScriptLiteralDenyLiteralBytes)
	}
	if !utf8.ValidString(e.Literal) {
		return fmt.Errorf("%s.literal must be valid UTF-8 text", field)
	}
	for _, r := range e.Literal {
		if !isConfiguredStaticScriptLiteralDenyPrintableRune(r) {
			return fmt.Errorf("%s.literal must contain only printable non-control text", field)
		}
	}
	return nil
}

func isConfiguredStaticScriptLiteralDenyPrintableRune(r rune) bool {
	return unicode.IsPrint(r) && !unicode.Is(unicode.Cc, r) && !unicode.Is(unicode.Cf, r)
}

func validateConfiguredStaticScriptLiteralDenyEntryID(field string, id string) error {
	if id == "" {
		return fmt.Errorf("%s is required", field)
	}
	if id != strings.TrimSpace(id) {
		return fmt.Errorf("%s must not contain leading or trailing whitespace", field)
	}
	if len(id) > maxConfiguredStaticScriptLiteralDenyEntryIDBytes {
		return fmt.Errorf("%s must not exceed %d bytes", field, maxConfiguredStaticScriptLiteralDenyEntryIDBytes)
	}
	if !isConfiguredStaticScriptLiteralDenyEntryIDAlnum(id[0]) || !isConfiguredStaticScriptLiteralDenyEntryIDAlnum(id[len(id)-1]) {
		return fmt.Errorf("%s must start and end with an ASCII letter or digit", field)
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if isConfiguredStaticScriptLiteralDenyEntryIDAlnum(b) || b == '.' || b == '_' || b == '-' {
			continue
		}
		return fmt.Errorf("%s may contain only ASCII letters, digits, dot, underscore, or hyphen", field)
	}
	return nil
}

func isConfiguredStaticScriptLiteralDenyEntryIDAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func (c NomadConfig) Validate(field string) error {
	if strings.TrimSpace(c.BaseURL) == "" {
		return fmt.Errorf("%s.base_url is required", field)
	}
	if err := validateNomadBaseURL(c.BaseURL); err != nil {
		return fmt.Errorf("%s.base_url %w", field, err)
	}
	if !isNomadServerName(c.ServerName) {
		return fmt.Errorf("%s.server_name must be the DNS name in Nomad's HTTPS server certificate (for example server.global.nomad)", field)
	}
	if c.RootCAFile == "" || !filepath.IsAbs(c.RootCAFile) || filepath.Clean(c.RootCAFile) != c.RootCAFile ||
		strings.TrimSpace(c.RootCAFile) != c.RootCAFile || strings.ContainsRune(c.RootCAFile, 0) {
		return fmt.Errorf("%s.root_ca_file must be a clean absolute path", field)
	}
	if !isLowerHexSHA256(c.ServerSPKISHA256) {
		return fmt.Errorf("%s.server_spki_sha256 must be the lowercase hex SHA-256 of Nomad's server public key (64 characters)", field)
	}
	if strings.TrimSpace(c.Datacenter) == "" {
		return fmt.Errorf("%s.datacenter is required", field)
	}
	if c.TimeoutSeconds <= 0 {
		return fmt.Errorf("%s.timeout_seconds must be greater than 0", field)
	}
	if c.TokenFile == "" || !filepath.IsAbs(c.TokenFile) || filepath.Clean(c.TokenFile) != c.TokenFile ||
		strings.TrimSpace(c.TokenFile) != c.TokenFile || strings.ContainsRune(c.TokenFile, 0) {
		return fmt.Errorf("%s.token_file must be a clean absolute path", field)
	}
	if filepath.Dir(c.TokenFile) == string(os.PathSeparator) {
		return fmt.Errorf("%s.token_file must have a non-root parent directory", field)
	}
	return nil
}

// validateNomadBaseURL accepts only https://<loopback IP literal>:<port>
// with no user, path, query or fragment: Nomad's API stays on loopback, and
// ES never resolves a name to reach it.
func validateNomadBaseURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawPath != "" || parsed.RawQuery != "" ||
		parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" {
		return fmt.Errorf("must be https://<loopback IP>:<port> with no path, query or fragment")
	}
	host, port, err := net.SplitHostPort(parsed.Host)
	if err != nil || port == "" {
		return fmt.Errorf("must name an explicit port")
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return fmt.Errorf("must name a port from 1 to 65535")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || !addr.Unmap().IsLoopback() || addr.String() != host {
		return fmt.Errorf("must name a loopback IP address, not a host name")
	}
	return nil
}

// isNomadServerName accepts a lowercase DNS name of dot-separated labels
// (letters, digits and inner hyphens, 1 to 63 characters each), at most 253
// characters, that is not an IP address.
func isNomadServerName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !(b >= 'a' && b <= 'z') && !(b >= '0' && b <= '9') && b != '-' {
				return false
			}
		}
	}
	return true
}

func isLowerHexSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !(b >= '0' && b <= '9') && !(b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

func (c ExecutionConfig) Validate(field string) error {
	if strings.TrimSpace(c.StagingRootDir) == "" {
		return fmt.Errorf("%s.staging_root_dir is required", field)
	}
	if strings.TrimSpace(c.BaseImage) == "" {
		return fmt.Errorf("%s.base_image is required", field)
	}
	if strings.TrimSpace(c.ResultsRootDir) == "" {
		return fmt.Errorf("%s.results_root_dir is required", field)
	}
	if !filepath.IsAbs(strings.TrimSpace(c.StagingRootDir)) {
		return fmt.Errorf("%s.staging_root_dir must be an absolute path", field)
	}
	if !filepath.IsAbs(strings.TrimSpace(c.ResultsRootDir)) {
		return fmt.Errorf("%s.results_root_dir must be an absolute path", field)
	}
	if pathsOverlap(cleanRoot(c.StagingRootDir), cleanRoot(c.ResultsRootDir)) {
		return fmt.Errorf("%s.results_root_dir must be separate from %s.staging_root_dir", field, field)
	}
	if strings.TrimSpace(c.RuntimeSupportBinary) == "" {
		return fmt.Errorf("%s.runtime_support_binary is required", field)
	}
	if !filepath.IsAbs(strings.TrimSpace(c.RuntimeSupportBinary)) {
		return fmt.Errorf("%s.runtime_support_binary must be an absolute path", field)
	}
	if strings.TrimSpace(c.SPIREWorkloadAPISocketPath) == "" {
		return fmt.Errorf("%s.spire_workload_api_socket_path is required", field)
	}
	if !filepath.IsAbs(strings.TrimSpace(c.SPIREWorkloadAPISocketPath)) {
		return fmt.Errorf("%s.spire_workload_api_socket_path must be an absolute path", field)
	}
	if c.RuntimeIdentityTmpfsSize < 0 {
		return fmt.Errorf("%s.runtime_identity_tmpfs_size must be greater than or equal to 0", field)
	}
	if c.RuntimeIdentityTmpfsSize > maxRuntimeIdentityTmpfsSizeBytes {
		return fmt.Errorf("%s.runtime_identity_tmpfs_size must not exceed %d bytes", field, maxRuntimeIdentityTmpfsSizeBytes)
	}
	if err := c.RuntimeProfiles.Validate(field + ".runtime_profiles"); err != nil {
		return err
	}
	if err := c.RetainedResultAuth.Validate(field + ".retained_result_auth"); err != nil {
		return err
	}
	return nil
}

// Validate checks the identifiers and the form of the key's path.
// Config.validatePlacement checks where the key lies.
func (c RetainedResultAuthConfig) Validate(field string) error {
	if !validRetainedResultAuthIdentifier(c.StoreID) {
		return fmt.Errorf("%s.store_id must be a canonical 1-32 byte identifier", field)
	}
	if !validRetainedResultAuthIdentifier(c.KeyID) {
		return fmt.Errorf("%s.key_id must be a canonical 1-32 byte identifier", field)
	}
	if c.KeyFile == "" || !filepath.IsAbs(c.KeyFile) || filepath.Clean(c.KeyFile) != c.KeyFile ||
		strings.TrimSpace(c.KeyFile) != c.KeyFile || strings.ContainsRune(c.KeyFile, 0) {
		return fmt.Errorf("%s.key_file must be a clean absolute path", field)
	}
	if filepath.Dir(c.KeyFile) == string(os.PathSeparator) {
		return fmt.Errorf("%s.key_file must have a non-root parent directory", field)
	}
	return nil
}

func validRetainedResultAuthIdentifier(value string) bool {
	if len(value) < 1 || len(value) > 32 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for i := 1; i < len(value); i++ {
		c := value[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func (c RuntimeProfilesConfig) Validate(field string) error {
	if err := c.ControlPlaneNormalShell.Validate(field + ".control_plane_normal_shell"); err != nil {
		return err
	}
	return c.Agent.Validate(field + ".agent")
}

// Validate checks the agent runtime profile when it is enabled.
func (c AgentRuntimeProfileConfig) Validate(field string) error {
	if !c.Enabled {
		return nil
	}
	if !isDigestPinnedImage(c.Image) {
		return fmt.Errorf("%s.image must be an image pinned by digest, written <name>@sha256:<64 lowercase hex digits> without a tag", field)
	}
	if c.MaxTimeoutSeconds < 1 || c.MaxTimeoutSeconds > maximumAgentMaxTimeoutSeconds {
		return fmt.Errorf("%s.max_timeout_seconds must be from 1 to %d", field, maximumAgentMaxTimeoutSeconds)
	}
	if c.MaxCPU < MinimumAgentCPU || c.MaxCPU > MaximumRunLimit {
		return fmt.Errorf("%s.max_cpu must be from %d to %d", field, MinimumAgentCPU, MaximumRunLimit)
	}
	if c.MaxMemoryMB < minimumAgentMaxMemoryMB || c.MaxMemoryMB > MaximumRunLimit {
		return fmt.Errorf("%s.max_memory_mb must be from %d to %d", field, minimumAgentMaxMemoryMB, MaximumRunLimit)
	}
	if c.MaxProcesses < minimumAgentMaxProcesses || c.MaxProcesses > maximumAgentMaxProcesses {
		return fmt.Errorf("%s.max_processes must be from %d to %d", field, minimumAgentMaxProcesses, maximumAgentMaxProcesses)
	}
	return nil
}

// isDigestPinnedImage reports whether image is <name>@sha256:<64 lowercase
// hex digits> with a name that carries no tag. The name is an optional
// registry host, with an optional port, and path components, each of the
// characters Docker allows there. A colon anywhere but before the host's port
// would start a tag, which names whatever was last pushed under it, and
// which Nomad drops when a digest follows, so an image with both would not
// run what its text says.
func isDigestPinnedImage(image string) bool {
	name, digest, found := strings.Cut(image, "@sha256:")
	if !found || !isLowerHexSHA256(digest) || len(name) > maximumImageNameBytes {
		return false
	}
	components := strings.Split(name, "/")
	if len(components) > 1 && imageRegistryHost.MatchString(components[0]) {
		components = components[1:]
	}
	for _, component := range components {
		if !imagePathComponent.MatchString(component) {
			return false
		}
	}
	return true
}

// maximumImageNameBytes is Docker's limit for an image name.
const maximumImageNameBytes = 255

// The parts of Docker's image reference grammar: a registry host with an
// optional port, and one path component.
var (
	imageRegistryHost  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::[0-9]{1,5})?$`)
	imagePathComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$`)
)

func (c ControlPlaneNormalShellProfileConfig) Validate(field string) error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.Image) == "" {
		return fmt.Errorf("%s.image is required when enabled", field)
	}
	if strings.TrimSpace(c.CodexCLIPath) == "" {
		return fmt.Errorf("%s.codex_cli_path is required when enabled", field)
	}
	if !filepath.IsAbs(strings.TrimSpace(c.CodexCLIPath)) {
		return fmt.Errorf("%s.codex_cli_path must be an absolute container path", field)
	}
	if strings.TrimSpace(c.CredentialVaultSecretPath) == "" {
		return fmt.Errorf("%s.credential_vault_secret_path is required when enabled", field)
	}
	if strings.HasPrefix(strings.TrimSpace(c.CredentialVaultSecretPath), "/") {
		return fmt.Errorf("%s.credential_vault_secret_path must be a Vault API path without a leading slash", field)
	}
	if strings.Contains(strings.TrimSpace(c.CredentialVaultSecretPath), "..") {
		return fmt.Errorf("%s.credential_vault_secret_path must not contain path traversal segments", field)
	}
	if strings.TrimSpace(c.CredentialVaultSecretField) == "" {
		return fmt.Errorf("%s.credential_vault_secret_field is required when enabled", field)
	}
	return nil
}

func pathsOverlap(left string, right string) bool {
	if left == right {
		return true
	}
	relative, err := filepath.Rel(left, right)
	if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return true
	}
	relative, err = filepath.Rel(right, left)
	if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return true
	}
	return false
}

func (c ExecutionConfig) EffectiveRuntimeIdentityTmpfsSize() int64 {
	if c.RuntimeIdentityTmpfsSize <= 0 {
		return defaultRuntimeIdentityTmpfsSizeBytes
	}
	return c.RuntimeIdentityTmpfsSize
}

func (s SignerVerifierConfig) Validate(field string) error {
	if strings.TrimSpace(s.Algorithm) != "ed25519" {
		return fmt.Errorf("%s.algorithm must be ed25519", field)
	}
	if strings.TrimSpace(s.KeyID) == "" {
		return fmt.Errorf("%s.key_id is required", field)
	}
	if strings.TrimSpace(s.PublicKeyHex) == "" {
		return fmt.Errorf("%s.public_key_hex is required", field)
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(s.PublicKeyHex))
	if err != nil {
		return fmt.Errorf("%s.public_key_hex must be valid hex", field)
	}
	if len(decoded) != ed25519.PublicKeySize {
		return fmt.Errorf("%s.public_key_hex must be a %d-byte Ed25519 public key", field, ed25519.PublicKeySize)
	}
	// ES trusting a known key would admit evidence or a trust policy that
	// anyone signed (.docs/system_overview/contracts.md, section 3B).
	return knownkeys.Check(field+".public_key_hex", decoded)
}

// Ed25519Key returns the key ID and the public key ES verifies with for this
// signer: the key ID with white space trimmed, and the public key decoded
// from its trimmed hex. ES builds its verifiers from it
// (es/admission, newEd25519Verifier), and so does a tool that must verify
// what ES verifies, such as the revocation carry-over command. Call Validate
// first: Ed25519Key does not check the key.
func (s SignerVerifierConfig) Ed25519Key() (string, ed25519.PublicKey, error) {
	publicKey, err := hex.DecodeString(strings.TrimSpace(s.PublicKeyHex))
	if err != nil {
		return "", nil, fmt.Errorf("decode %s public key: %w", s.KeyID, err)
	}
	return strings.TrimSpace(s.KeyID), ed25519.PublicKey(publicKey), nil
}

func (c WorkloadVaultAuthConfig) Validate() error {
	if !isValidAuthMode(c.DefaultMode) {
		return fmt.Errorf("workload_vault_auth.default_mode must be vault_identity_jwt")
	}
	return nil
}

func isValidAuthMode(value WorkloadVaultAuthMode) bool {
	switch value {
	case WorkloadVaultAuthModeVaultIdentityJWT:
		return true
	default:
		return false
	}
}

func (c WorkloadVaultAuthConfig) Resolve(vault runtimeconfig.WorkloadZoneVaultConfig) (ResolvedWorkloadVaultAuthPlan, error) {
	normalized := vault.Normalized()
	if err := normalized.Validate(); err != nil {
		return ResolvedWorkloadVaultAuthPlan{}, err
	}

	return ResolvedWorkloadVaultAuthPlan{
		Mode:        c.DefaultMode,
		Address:     normalized.Address,
		AuthMount:   normalized.AuthMount,
		AuthRole:    normalized.AuthRole,
		JWTAudience: normalized.JWTAudience,
		CABundlePEM: normalized.CABundlePEM,
	}, nil
}

func (c Config) ReadTimeout() time.Duration {
	return time.Duration(c.HTTP.ReadTimeoutSeconds) * time.Second
}

func (c Config) WriteTimeout() time.Duration {
	return time.Duration(c.HTTP.WriteTimeoutSeconds) * time.Second
}

func (c Config) ShutdownTimeout() time.Duration {
	return time.Duration(c.HTTP.ShutdownTimeoutSeconds) * time.Second
}

func (c Config) SubmitConfigured() bool {
	return c.Nomad.BaseURL != "" ||
		c.Nomad.ServerName != "" ||
		c.Nomad.RootCAFile != "" ||
		c.Nomad.ServerSPKISHA256 != "" ||
		c.Nomad.Datacenter != "" ||
		c.Nomad.TimeoutSeconds != 0 ||
		c.Nomad.TokenFile != "" ||
		c.Execution.StagingRootDir != "" ||
		c.Execution.ResultsRootDir != "" ||
		c.Execution.BaseImage != "" ||
		c.Execution.RuntimeSupportBinary != "" ||
		c.Execution.SPIREWorkloadAPISocketPath != "" ||
		c.Execution.RuntimeProfiles.ControlPlaneNormalShell.Enabled ||
		c.Execution.RuntimeProfiles.Agent.Enabled
}

// submitOnlyFieldSet names the first field that only submit uses when submit
// is not configured, or "" when none is set. None of these fields makes submit
// configured by itself.
func (c Config) submitOnlyFieldSet() string {
	for _, field := range []struct {
		name string
		set  bool
	}{
		{"execution.retained_result_auth.store_id", c.Execution.RetainedResultAuth.StoreID != ""},
		{"execution.retained_result_auth.key_id", c.Execution.RetainedResultAuth.KeyID != ""},
		{"execution.retained_result_auth.key_file", c.Execution.RetainedResultAuth.KeyFile != ""},
		{"execution.runtime_identity_tmpfs_size", c.Execution.RuntimeIdentityTmpfsSize != 0},
	} {
		if field.set {
			return field.name
		}
	}
	return ""
}
