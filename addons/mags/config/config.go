package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"execution-substrate/addons/mags/money"
	"execution-substrate/addons/mags/runlookup"
	"execution-substrate/internal/exactkeys"
	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/timeoutlimit"
)

// Config is the configuration of MAGS. No setting changes where a vendor is or
// whose certificates MAGS trusts there, and there is none to look for.
type Config struct {
	HTTP        HTTPConfig         `json:"http"`
	TLS         TLSConfig          `json:"tls"`
	RunLookup   RunLookupConfig    `json:"run_lookup"`
	SecretStore storeconfig.Config `json:"secret_store"`
	Scopes      []ScopeConfig      `json:"scopes"`
	State       StateConfig        `json:"state"`
}

// HTTPConfig is where others ask MAGS whether it is ready. Runs never reach it.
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

// RunLookupConfig is where MAGS asks about a run.
type RunLookupConfig struct {
	URL            string `json:"url"`
	ServerName     string `json:"server_name"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	RootCAFile     string `json:"root_ca_file"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// ScopeConfig is what the runs that reach MAGS at one address may do.
type ScopeConfig struct {
	Name string `json:"name"`
	// BindAddress and Port are where those runs reach MAGS.
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	// ClientSubnet holds their addresses. MAGS closes a connection from any
	// other.
	ClientSubnet string           `json:"client_subnet"`
	ModelAPIs    []ModelAPIConfig `json:"model_apis"`
	// MaxRunSpendUSD is the most that one run may spend.
	MaxRunSpendUSD string `json:"max_run_spend_usd"`
	// MaxAnswerAgeSeconds is nil when the owner leaves it out.
	MaxAnswerAgeSeconds *int `json:"max_answer_age_seconds,omitempty"`
}

// ModelAPIConfig is the part of a scope for one model API.
type ModelAPIConfig struct {
	API     string   `json:"api"`
	KeyName string   `json:"key_name"`
	Models  []string `json:"models"`
}

// StateConfig is where the ledgers are.
type StateConfig struct {
	Dir string `json:"dir"`
	// MaxBytes is the most that they may come to take together.
	MaxBytes int64 `json:"max_bytes"`
}

const (
	maxTimeoutSeconds = 60
	// defaultMaxAnswerAgeSeconds is five minutes, and maxMaxAnswerAgeSeconds a
	// week, which no run lasts for.
	defaultMaxAnswerAgeSeconds = 300
	maxMaxAnswerAgeSeconds     = 604800
)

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

// Validate checks everything that needs no file and no knowledge of a vendor.
func (c Config) Validate() error {
	for _, text := range []struct{ name, value string }{
		{"tls.cert_file", c.TLS.CertFile},
		{"tls.key_file", c.TLS.KeyFile},
		{"tls.client_ca_file", c.TLS.ClientCAFile},
	} {
		if strings.TrimSpace(text.value) == "" {
			return fmt.Errorf("%s is required", text.name)
		}
	}
	if _, err := hostAddress("http.bind_address", c.HTTP.BindAddress); err != nil {
		return err
	}
	if err := checkPort("http.port", c.HTTP.Port); err != nil {
		return err
	}
	for _, timeout := range []struct {
		name    string
		seconds int
	}{
		{"http.read_timeout_seconds", c.HTTP.ReadTimeoutSeconds},
		{"http.write_timeout_seconds", c.HTTP.WriteTimeoutSeconds},
		{"http.shutdown_timeout_seconds", c.HTTP.ShutdownTimeoutSeconds},
	} {
		if err := timeoutlimit.Check(timeout.name, timeout.seconds); err != nil {
			return err
		}
	}
	if err := c.RunLookup.validate(); err != nil {
		return err
	}
	if err := c.SecretStore.Validate(); err != nil {
		return err
	}
	if err := c.validateScopes(); err != nil {
		return err
	}
	if c.State.MaxBytes <= 0 {
		return fmt.Errorf("state.max_bytes must be greater than 0")
	}
	if dir := c.State.Dir; !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return fmt.Errorf("state.dir %q must be an absolute path without \"..\", doubled or closing slashes", dir)
	}
	return nil
}

// checkPort refuses 0 too, which a setting that is missing has.
func checkPort(name string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s must be between 1 and 65535", name)
	}
	return nil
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

func (r RunLookupConfig) validate() error {
	if err := runlookup.CheckURL(r.URL); err != nil {
		return fmt.Errorf("run_lookup.url %w", err)
	}
	if strings.TrimSpace(r.ServerName) == "" {
		return fmt.Errorf("run_lookup.server_name is required")
	}
	for _, path := range r.files() {
		if !filepath.IsAbs(path.Value) {
			return fmt.Errorf("%s must be an absolute path", path.Name)
		}
	}
	if r.TimeoutSeconds < 1 || r.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("run_lookup.timeout_seconds must be between 1 and %d", maxTimeoutSeconds)
	}
	return nil
}

func (r RunLookupConfig) files() []pathtrust.Path {
	return []pathtrust.Path{
		{Name: "run_lookup.client_cert_file", Value: r.ClientCertFile},
		{Name: "run_lookup.client_key_file", Value: r.ClientKeyFile},
		{Name: "run_lookup.root_ca_file", Value: r.RootCAFile},
	}
}

// Timeout is how long MAGS waits for an answer that is not held back.
func (r RunLookupConfig) Timeout() time.Duration {
	return time.Duration(r.TimeoutSeconds) * time.Second
}

func (c Config) validateScopes() error {
	if len(c.Scopes) == 0 {
		return fmt.Errorf("scopes must name at least one scope")
	}
	http, _ := hostAddress("", c.HTTP.BindAddress)
	for i, scope := range c.Scopes {
		at := fmt.Sprintf("scopes[%d]", i)
		if err := scope.validate(at); err != nil {
			return err
		}
		address, _ := hostAddress("", scope.BindAddress)
		if address == http {
			return fmt.Errorf("http.bind_address and %s.bind_address are the same: give MAGS another address for http, which no run can reach", at)
		}
		subnet, _ := scope.Clients()
		for j, other := range c.Scopes[:i] {
			if other.Name == scope.Name {
				return fmt.Errorf("scopes[%d] and %s are both named %q", j, at, scope.Name)
			}
			if otherAddress, _ := hostAddress("", other.BindAddress); otherAddress == address {
				return fmt.Errorf("scopes[%d].bind_address and %s.bind_address are the same: MAGS tells scopes apart by them", j, at)
			}
			if clients, _ := other.Clients(); clients.Overlaps(subnet) {
				return fmt.Errorf("scopes[%d].client_subnet and %s.client_subnet overlap: give each scope a network of its own", j, at)
			}
		}
	}
	return nil
}

func (s ScopeConfig) validate(at string) error {
	if !runlookup.ValidName(s.Name) {
		return fmt.Errorf("%s.name %q must be 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end", at, s.Name)
	}
	if _, err := hostAddress(at+".bind_address", s.BindAddress); err != nil {
		return err
	}
	if err := checkPort(at+".port", s.Port); err != nil {
		return err
	}
	if _, err := s.Clients(); err != nil {
		return fmt.Errorf("%s.client_subnet %q must be a network such as 10.0.0.0/24", at, s.ClientSubnet)
	}
	if len(s.ModelAPIs) == 0 {
		return fmt.Errorf("%s.model_apis must name at least one model API", at)
	}
	for i, access := range s.ModelAPIs {
		at := fmt.Sprintf("%s.model_apis[%d]", at, i)
		if access.API == "" {
			return fmt.Errorf("%s.api is required", at)
		}
		if slices.ContainsFunc(s.ModelAPIs[:i], func(other ModelAPIConfig) bool { return other.API == access.API }) {
			return fmt.Errorf("%s names %q a second time: put its models into one entry", at, access.API)
		}
		if err := secretstore.CheckName(at+".key_name", access.KeyName); err != nil {
			return err
		}
		if len(access.Models) == 0 {
			return fmt.Errorf("%s.models must name at least one model", at)
		}
		for j, model := range access.Models {
			if model == "" || slices.Contains(access.Models[:j], model) {
				return fmt.Errorf("%s.models[%d] %q must be the name of a model that is not in the list yet", at, j, model)
			}
		}
	}
	if _, err := money.ParseSpendCap(s.MaxRunSpendUSD); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if age := s.MaxAnswerAgeSeconds; age != nil && (*age < 0 || *age > maxMaxAnswerAgeSeconds) {
		return fmt.Errorf("%s.max_answer_age_seconds must be between 0 and %d", at, maxMaxAnswerAgeSeconds)
	}
	return nil
}

// Clients is the parsed client_subnet.
func (s ScopeConfig) Clients() (netip.Prefix, error) {
	subnet, err := netip.ParsePrefix(s.ClientSubnet)
	if err != nil {
		return netip.Prefix{}, err
	}
	// No client has an IPv4 address in its IPv6 spelling.
	if subnet != subnet.Masked() || subnet.Bits() == 0 || subnet.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%s is not a network", s.ClientSubnet)
	}
	return subnet, nil
}

// MaxAnswerAge is how long an active run goes on without an answer about it.
func (s ScopeConfig) MaxAnswerAge() time.Duration {
	seconds := defaultMaxAnswerAgeSeconds
	if s.MaxAnswerAgeSeconds != nil {
		seconds = *s.MaxAnswerAgeSeconds
	}
	return time.Duration(seconds) * time.Second
}

// TrustedPaths are the paths of c that MAGS holds to the parent-folder rule
// when it starts (internal/pathtrust). The config file itself is not here:
// the program checks it.
func (c Config) TrustedPaths() []pathtrust.Path {
	paths := []pathtrust.Path{
		{Name: "tls.cert_file", Value: c.TLS.CertFile},
		{Name: "tls.key_file", Value: c.TLS.KeyFile},
		{Name: "tls.client_ca_file", Value: c.TLS.ClientCAFile},
	}
	paths = append(paths, c.RunLookup.files()...)
	paths = append(paths, c.SecretStore.TrustedPaths()...)
	return append(paths, pathtrust.Path{Name: "state.dir", Value: c.State.Dir, Folder: true})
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
