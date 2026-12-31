package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"execution-substrate/egs/contract"
	"execution-substrate/internal/knownkeys"
	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/timeoutlimit"
)

type Config struct {
	HTTP         HTTPConfig                   `json:"http"`
	TLS          TLSConfig                    `json:"tls"`
	Security     SecurityConfig               `json:"security"`
	Signer       SignerConfig                 `json:"signer"`
	SecretStore  storeconfig.Config           `json:"secret_store"`
	RuntimeTrust contract.RuntimeTrustPolicy  `json:"runtime_trust"`
	Publication  contract.PublicationMetadata `json:"publication"`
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
}

// SignerConfig names the key that EGS signs with: KeyID is what others call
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

	// Who writes this file chooses the key that EGS signs with and the store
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

	if err := c.Signer.Validate(); err != nil {
		return err
	}
	if err := c.SecretStore.Validate(); err != nil {
		return err
	}
	if err := c.RuntimeTrust.Validate(); err != nil {
		return err
	}
	if err := c.Publication.Validate(); err != nil {
		return err
	}
	v1Bytes, v2Bytes := contract.TrustModelResponseLengths(c.RuntimeTrust, c.Publication, c.Signer.KeyID)
	if length := max(v1Bytes, v2Bytes); length > contract.MaxTrustModelResponseBytes {
		return fmt.Errorf("the trust model answer would be %d bytes, longer than the %d-byte limit; "+
			"ES reads no longer one", length, contract.MaxTrustModelResponseBytes)
	}

	return nil
}

func (s SignerConfig) Validate() error {
	if strings.TrimSpace(s.Algorithm) != "ed25519" {
		// TODO: EGS v1 supports only Ed25519 because that is the currently
		// 		 validated trust-model path. This is an explicit slice boundary, not a
		// 		 generic signing framework. Revisit only if a concrete second algorithm
		// 		 is required by a live contract.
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
	// A known key would let anyone sign a trust policy as this EGS
	// (.docs/system_overview/contracts.md, section 3B).
	if err := knownkeys.Check("signer.public_key_hex", publicKey); err != nil {
		return nil, err
	}
	return publicKey, nil
}

// TrustedPaths are the paths of c that EGS holds to the parent-folder rule
// when it starts (internal/pathtrust): its TLS files and those of its login to
// the secret store. The config file itself is not here; cmd/egs checks it.
func (c Config) TrustedPaths() []pathtrust.Path {
	return append([]pathtrust.Path{
		{Name: "tls.cert_file", Value: c.TLS.CertFile},
		{Name: "tls.key_file", Value: c.TLS.KeyFile},
		{Name: "tls.client_ca_file", Value: c.TLS.ClientCAFile},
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
