package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"execution-substrate/internal/callerallowlist"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/knownkeys"
	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/timeoutlimit"
)

type Config struct {
	HTTP          HTTPConfig          `json:"http"`
	TLS           TLSConfig           `json:"tls"`
	Security      SecurityConfig      `json:"security"`
	Authorization AuthorizationConfig `json:"authorization"`
	Dependencies  DependenciesConfig  `json:"dependencies"`
	Signer        SignerConfig        `json:"signer"`
	SecretStore   storeconfig.Config  `json:"secret_store"`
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
	ArtifactRegistry DependencyConfig `json:"artifact_registry"`
}

type DependencyConfig struct {
	BaseURL        string `json:"base_url"`
	ServerName     string `json:"server_name"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	RootCAFile     string `json:"root_ca_file"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// SignerConfig names the key that AGS signs with: KeyID is what others call
// it, KeyName what the secret store does, and PublicKeyHex its public half.
// The private half is in the store and nowhere else.
type SignerConfig struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"key_id"`
	KeyName      string `json:"key_name"`
	PublicKeyHex string `json:"public_key_hex"`
}

func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, fmt.Errorf("config path is required")
	}

	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer file.Close()

	// Who writes this file chooses the key that AGS signs with and the store
	// that holds it, so only its owner may write it, and only the account that
	// runs the service, its group and root may read it
	// (.docs/system_overview/configuration.md, "Signing keys"). The check is
	// on the opened file, so it judges the file that is read.
	info, err := file.Stat()
	if err != nil {
		return Config{}, fmt.Errorf("inspect config: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0 {
		return Config{}, fmt.Errorf("config must be a regular file that other users cannot read or write, and that its group cannot write: mode %04o: set 0600, or 0640 with the service's group", info.Mode().Perm())
	}

	var cfg Config
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Config{}, fmt.Errorf("decode config: trailing data after first JSON document")
	}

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
	if err := callerallowlist.ValidatePrefixes("authorization.allowed_spiffe_path_prefixes", c.Authorization.AllowedSPIFFEPathPrefixes); err != nil {
		return err
	}

	if err := c.Dependencies.ArtifactRegistry.Validate("dependencies.artifact_registry"); err != nil {
		return err
	}
	if err := c.Signer.Validate(); err != nil {
		return err
	}
	if err := c.SecretStore.Validate(); err != nil {
		return err
	}
	return nil
}

func (c DependencyConfig) Validate(field string) error {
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
	return timeoutlimit.Check(field+".timeout_seconds", c.TimeoutSeconds)
}

func (s SignerConfig) Validate() error {
	if strings.TrimSpace(s.Algorithm) != "ed25519" {
		return fmt.Errorf("signer.algorithm must be ed25519")
	}
	if strings.TrimSpace(s.KeyID) == "" {
		return fmt.Errorf("signer.key_id is required")
	}
	if err := secretstore.CheckName("signer.key_name", s.KeyName); err != nil {
		return err
	}
	_, err := s.PublicKey()
	return err
}

// PublicKey returns the key that PublicKeyHex spells.
func (s SignerConfig) PublicKey() (ed25519.PublicKey, error) {
	if strings.TrimSpace(s.PublicKeyHex) == "" {
		return nil, fmt.Errorf("signer.public_key_hex is required")
	}
	publicKey, err := hex.DecodeString(strings.TrimSpace(s.PublicKeyHex))
	if err != nil {
		return nil, fmt.Errorf("signer.public_key_hex must be valid hex")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("signer.public_key_hex must be a %d-byte Ed25519 public key", ed25519.PublicKeySize)
	}
	// A known key would let anyone seal evidence as this AGS
	// (.docs/system_overview/contracts.md, section 3B).
	if err := knownkeys.Check("signer.public_key_hex", publicKey); err != nil {
		return nil, err
	}
	return publicKey, nil
}

// TrustedPaths are the paths of c that AGS holds to the parent-folder rule
// when it starts (internal/pathtrust): its TLS files, those of its ARS client
// and those of its login to the secret store. The config file itself is not
// here; cmd/ags checks it.
func (c Config) TrustedPaths() []pathtrust.Path {
	return append([]pathtrust.Path{
		{Name: "tls.cert_file", Value: c.TLS.CertFile},
		{Name: "tls.key_file", Value: c.TLS.KeyFile},
		{Name: "tls.client_ca_file", Value: c.TLS.ClientCAFile},
		{Name: "dependencies.artifact_registry.client_cert_file", Value: c.Dependencies.ArtifactRegistry.ClientCertFile},
		{Name: "dependencies.artifact_registry.client_key_file", Value: c.Dependencies.ArtifactRegistry.ClientKeyFile},
		{Name: "dependencies.artifact_registry.root_ca_file", Value: c.Dependencies.ArtifactRegistry.RootCAFile},
	}, c.SecretStore.TrustedPaths()...)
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
