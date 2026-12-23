package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"execution-substrate/es/contract"
	"execution-substrate/internal/exactkeys"
	"execution-substrate/internal/pathtrust"
)

// Config is the configuration of MAGS. No setting changes where a vendor is or
// whose certificates MAGS trusts there, and there is none to look for.
type Config struct {
	HTTP       HTTPConfig       `json:"http"`
	TLS        TLSConfig        `json:"tls"`
	Security   SecurityConfig   `json:"security"`
	Lanes      []LaneConfig     `json:"lanes"`
	State      StateConfig      `json:"state"`
	VendorKeys VendorKeysConfig `json:"vendor_keys"`
}

// HTTPConfig is where ES reaches MAGS. Runs never do.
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

// LaneConfig is one lane whose door MAGS is.
type LaneConfig struct {
	Name string `json:"name"`
	// BindAddress and Port are where the runs of the lane reach MAGS.
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	// ClientSubnet holds the addresses of the lane's runs. MAGS closes a
	// connection from any other.
	ClientSubnet string `json:"client_subnet"`
}

// StateConfig is where the allowances and the ledgers are.
type StateConfig struct {
	Dir string `json:"dir"`
	// MaxBytes is the most that they may come to take together.
	MaxBytes int64 `json:"max_bytes"`
}

type VendorKeysConfig struct {
	Dir string `json:"dir"`
}

// Service is what the parent-folder rule calls MAGS in its refusals.
const Service = pathtrust.Service("MAGS")

func Load(path string) (Config, error) {
	document, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(document, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	// This also refuses a key that MAGS does not have.
	if err := exactkeys.Check(document, cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	for _, text := range []struct{ name, value string }{
		{"tls.cert_file", c.TLS.CertFile},
		{"tls.key_file", c.TLS.KeyFile},
		{"tls.client_ca_file", c.TLS.ClientCAFile},
		{"security.bootstrap_issuer_common_name", c.Security.BootstrapIssuerCommonName},
	} {
		if strings.TrimSpace(text.value) == "" {
			return fmt.Errorf("%s is required", text.name)
		}
	}
	if _, err := hostAddress("http.bind_address", c.HTTP.BindAddress); err != nil {
		return err
	}
	if c.HTTP.Port < 0 || c.HTTP.Port > 65535 {
		return fmt.Errorf("http.port must be between 0 and 65535")
	}
	for _, timeout := range []struct {
		name    string
		seconds int
	}{
		{"http.read_timeout_seconds", c.HTTP.ReadTimeoutSeconds},
		{"http.write_timeout_seconds", c.HTTP.WriteTimeoutSeconds},
		{"http.shutdown_timeout_seconds", c.HTTP.ShutdownTimeoutSeconds},
	} {
		if timeout.seconds <= 0 {
			return fmt.Errorf("%s must be greater than 0", timeout.name)
		}
	}
	if err := c.validateLanes(); err != nil {
		return err
	}
	if c.State.MaxBytes <= 0 {
		return fmt.Errorf("state.max_bytes must be greater than 0")
	}
	return c.validateFolders()
}

// hostAddress parses where a server listens. That must not be every address,
// in either spelling of an IPv4 one: other networks would reach it.
func hostAddress(name, value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Unmap().IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("%s %q must be one IP address of this host", name, value)
	}
	return address.Unmap(), nil
}

func (c Config) validateLanes() error {
	if len(c.Lanes) == 0 {
		return fmt.Errorf("lanes must name at least one lane")
	}
	for i, lane := range c.Lanes {
		at := fmt.Sprintf("lanes[%d]", i)
		if !contract.ValidName(lane.Name) {
			return fmt.Errorf("%s.name %q must be lower-case letters, digits and hyphens, at most 63 of them", at, lane.Name)
		}
		address, err := hostAddress(at+".bind_address", lane.BindAddress)
		if err != nil {
			return err
		}
		if control, _ := hostAddress("", c.HTTP.BindAddress); control == address {
			return fmt.Errorf("http.bind_address and %s.bind_address are the same: no run may reach the address for ES", at)
		}
		if lane.Port < 0 || lane.Port > 65535 {
			return fmt.Errorf("%s.port must be between 0 and 65535", at)
		}
		subnet, err := lane.Clients()
		if err != nil {
			return fmt.Errorf("%s.client_subnet %q must be a network such as 10.0.0.0/24", at, lane.ClientSubnet)
		}
		for j, other := range c.Lanes[:i] {
			if other.Name == lane.Name {
				return fmt.Errorf("lanes[%d] and %s are both named %q", j, at, lane.Name)
			}
			if clients, err := other.Clients(); err == nil && clients.Overlaps(subnet) {
				return fmt.Errorf("lanes[%d].client_subnet and %s.client_subnet overlap: MAGS tells lanes apart by them", j, at)
			}
		}
	}
	return nil
}

// Clients is the parsed client_subnet.
func (l LaneConfig) Clients() (netip.Prefix, error) {
	subnet, err := netip.ParsePrefix(l.ClientSubnet)
	if err != nil {
		return netip.Prefix{}, err
	}
	// No client has an IPv4 address in its IPv6 spelling.
	if subnet != subnet.Masked() || subnet.Bits() == 0 || subnet.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%s is not a network", l.ClientSubnet)
	}
	return subnet, nil
}

func (c Config) validateFolders() error {
	folders := []struct{ name, path string }{{"state.dir", c.State.Dir}, {"vendor_keys.dir", c.VendorKeys.Dir}}
	for _, folder := range folders {
		if !filepath.IsAbs(folder.path) || filepath.Clean(folder.path) != folder.path || folder.path == "/" {
			return fmt.Errorf("%s %q must be an absolute path without \"..\", doubled or closing slashes", folder.name, folder.path)
		}
	}
	state, keys := c.State.Dir+"/", c.VendorKeys.Dir+"/"
	if strings.HasPrefix(state, keys) || strings.HasPrefix(keys, state) {
		return fmt.Errorf("state.dir and vendor_keys.dir must be outside each other")
	}
	return nil
}

// TrustedPaths are the paths of c that MAGS holds to the parent-folder rule
// when it starts (internal/pathtrust). The config file itself is not here:
// the program checks it.
func (c Config) TrustedPaths() []pathtrust.Path {
	return []pathtrust.Path{
		{Name: "tls.cert_file", Value: c.TLS.CertFile},
		{Name: "tls.key_file", Value: c.TLS.KeyFile},
		{Name: "tls.client_ca_file", Value: c.TLS.ClientCAFile},
		{Name: "state.dir", Value: c.State.Dir, Folder: true, MadeAtStart: true},
		c.VendorKeys.TrustedPath(),
	}
}

// TrustedPath is the folder of the vendor keys. The first import makes it.
func (v VendorKeysConfig) TrustedPath() pathtrust.Path {
	return pathtrust.Path{Name: "vendor_keys.dir", Value: v.Dir, Folder: true, MadeAtStart: true}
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
