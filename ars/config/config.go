package config

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"execution-substrate/internal/callerallowlist"
	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/timeoutlimit"
)

type Config struct {
	HTTP          HTTPConfig          `json:"http"`
	TLS           TLSConfig           `json:"tls"`
	Security      SecurityConfig      `json:"security"`
	Authorization AuthorizationConfig `json:"authorization"`
	Storage       StorageConfig       `json:"storage"`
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

type AuthorizationConfig struct {
	AllowedSPIFFEPathPrefixes []string `json:"allowed_spiffe_path_prefixes"`
}

type StorageConfig struct {
	RootDir   string `json:"root_dir"`
	IndexFile string `json:"index_file"`
	// RuntimeDir is where ARS records a failed sync first, so that a restart
	// before the host reboots keeps its writes stopped: a directory for ARS
	// alone on a file system that only a reboot clears, such as one under
	// /run on Linux.
	RuntimeDir string `json:"runtime_dir"`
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

	if err := callerallowlist.ValidatePrefixes("authorization.allowed_spiffe_path_prefixes", c.Authorization.AllowedSPIFFEPathPrefixes); err != nil {
		return err
	}

	if strings.TrimSpace(c.Storage.RootDir) == "" {
		return fmt.Errorf("storage.root_dir is required")
	}
	if strings.TrimSpace(c.Storage.IndexFile) == "" {
		return fmt.Errorf("storage.index_file is required")
	}
	if strings.TrimSpace(c.Storage.RuntimeDir) == "" {
		return fmt.Errorf("storage.runtime_dir is required")
	}

	return nil
}

// RuntimeDirPath is the name of the runtime directory in TrustedPaths.
const RuntimeDirPath = "storage.runtime_dir"

// TrustedPaths are the paths of c that ARS holds to the parent-folder rule
// when it starts (internal/pathtrust): its TLS files and its storage. The
// folder of the index holds state too: ARS writes each new index and its
// record of a failed sync there, and reads that record when it starts.
// The config file itself is not here; cmd/ars checks it.
func (c Config) TrustedPaths() []pathtrust.Path {
	return []pathtrust.Path{
		{Name: "tls.cert_file", Value: c.TLS.CertFile},
		{Name: "tls.key_file", Value: c.TLS.KeyFile},
		{Name: "tls.client_ca_file", Value: c.TLS.ClientCAFile},
		{Name: "storage.root_dir", Value: c.Storage.RootDir, Folder: true},
		{Name: "storage.index_file", Value: c.Storage.IndexFile},
		{Name: "the folder of storage.index_file", Value: filepath.Dir(c.Storage.IndexFile), Folder: true},
		{Name: RuntimeDirPath, Value: c.Storage.RuntimeDir, Folder: true},
	}
}

// CheckTrustedPaths holds the paths of c that ARS trusts to the
// parent-folder rule, in their order, before ARS opens any of them
// (internal/pathtrust). It only looks: it makes no folder or file, takes no
// lock, opens no database and contacts nothing. The config checker calls it
// too, so both apply the same rule to the same paths.
func (c Config) CheckTrustedPaths() error {
	return c.checkTrustedPaths(c.TrustedPaths())
}

// CheckTrustedPathsWithRuntimeDirMadeAtStart holds the paths of c to the
// same rule as CheckTrustedPaths, except that a missing storage.runtime_dir
// is accepted when the folder above it passes the rule: systemd makes that
// folder for ARS at its start through the drop-in the service upgrade
// writes. ARS itself starts only with the folder there, and the live
// config's check still calls CheckTrustedPaths.
func (c Config) CheckTrustedPathsWithRuntimeDirMadeAtStart() error {
	paths := c.TrustedPaths()
	for i := range paths {
		if paths[i].Name == RuntimeDirPath {
			paths[i].MadeAtStart = true
		}
	}
	return c.checkTrustedPaths(paths)
}

func (c Config) checkTrustedPaths(paths []pathtrust.Path) error {
	for _, path := range paths {
		err := pathtrust.Service("ARS").Check(path)
		if err != nil && path.Name == RuntimeDirPath {
			err = runtimeDirRefused(err)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// runtimeDirRefused adds the same advice to err, the refusal of the runtime
// directory by the check of the paths ARS trusts. That check comes before
// OpenSyncFailureRecords, also when the directory is missing, and its text
// says how to repair a path, not that a record is lost with this one.
func runtimeDirRefused(err error) error {
	return fmt.Errorf("%w; if an ARS ran since the host started, reboot the host before you make a new runtime directory or name another one", err)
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
