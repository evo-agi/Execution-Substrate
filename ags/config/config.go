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
	"execution-substrate/internal/timeoutlimit"
)

type Config struct {
	HTTP          HTTPConfig          `json:"http"`
	TLS           TLSConfig           `json:"tls"`
	Security      SecurityConfig      `json:"security"`
	Authorization AuthorizationConfig `json:"authorization"`
	Dependencies  DependenciesConfig  `json:"dependencies"`
	Signer        SignerConfig        `json:"signer"`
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

type SignerConfig struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"key_id"`
	PrivateKeyHex string `json:"private_key_hex"`
	PublicKeyHex  string `json:"public_key_hex"`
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

	// This file holds the AGS private signing key, so only the account
	// that runs the service, its group and root may read it, and only its
	// owner may write it: who writes it chooses the key
	// (.docs/system_overview/configuration.md, "Signing keys"). The check is
	// on the opened file, so it judges the file that is read.
	info, err := file.Stat()
	if err != nil {
		return Config{}, fmt.Errorf("inspect config: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0 {
		return Config{}, fmt.Errorf("config holds the private signing key and must be a regular file that other users cannot read or write, and that its group cannot write: mode %04o: set 0600, or 0640 with the service's group", info.Mode().Perm())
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
	if strings.TrimSpace(s.PrivateKeyHex) == "" {
		return fmt.Errorf("signer.private_key_hex is required")
	}
	privateKeyBytes, err := hex.DecodeString(strings.TrimSpace(s.PrivateKeyHex))
	if err != nil {
		return fmt.Errorf("signer.private_key_hex must be valid hex")
	}
	if len(privateKeyBytes) != ed25519.PrivateKeySize && len(privateKeyBytes) != ed25519.SeedSize {
		return fmt.Errorf("signer.private_key_hex must be a %d-byte seed or %d-byte private key", ed25519.SeedSize, ed25519.PrivateKeySize)
	}
	if strings.TrimSpace(s.PublicKeyHex) == "" {
		return fmt.Errorf("signer.public_key_hex is required")
	}
	publicKeyBytes, err := hex.DecodeString(strings.TrimSpace(s.PublicKeyHex))
	if err != nil {
		return fmt.Errorf("signer.public_key_hex must be valid hex")
	}
	if len(publicKeyBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("signer.public_key_hex must be a %d-byte Ed25519 public key", ed25519.PublicKeySize)
	}
	// A known key would let anyone seal evidence as this AGS
	// (.docs/system_overview/contracts.md, section 3B).
	if err := knownkeys.CheckPrivate("signer.private_key_hex", privateKeyBytes); err != nil {
		return err
	}
	return knownkeys.Check("signer.public_key_hex", publicKeyBytes)
}

// TrustedPaths are the paths of c that AGS holds to the parent-folder rule
// when it starts (internal/pathtrust): its TLS files and those of its ARS
// client. The config file itself is not here; cmd/ags checks it.
func (c Config) TrustedPaths() []pathtrust.Path {
	return []pathtrust.Path{
		{Name: "tls.cert_file", Value: c.TLS.CertFile},
		{Name: "tls.key_file", Value: c.TLS.KeyFile},
		{Name: "tls.client_ca_file", Value: c.TLS.ClientCAFile},
		{Name: "dependencies.artifact_registry.client_cert_file", Value: c.Dependencies.ArtifactRegistry.ClientCertFile},
		{Name: "dependencies.artifact_registry.client_key_file", Value: c.Dependencies.ArtifactRegistry.ClientKeyFile},
		{Name: "dependencies.artifact_registry.root_ca_file", Value: c.Dependencies.ArtifactRegistry.RootCAFile},
	}
}

// CheckTrustedPaths holds the paths of c that AGS trusts to the
// parent-folder rule, in their order, before AGS opens any of them
// (internal/pathtrust). It only looks: it makes no folder or file, takes no
// lock, opens no database and contacts nothing. The config checker calls it
// too, so both apply the same rule to the same paths.
func (c Config) CheckTrustedPaths() error {
	return pathtrust.Service("AGS").Check(c.TrustedPaths()...)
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
