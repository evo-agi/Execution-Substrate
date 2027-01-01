package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"execution-substrate/internal/callerallowlist"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/timeoutlimit"
)

// AddonConfig is one entry of the list addons: an optional service that ES
// may ask whether it is ready, and that faces runs on a lane that names it.
// The contract is .docs/system_overview/addons.md, section 3.
type AddonConfig struct {
	Name           string `json:"name"`
	HealthURL      string `json:"health_url"`
	SPIFFEID       string `json:"spiffe_id"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	RootCAFile     string `json:"root_ca_file"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

const (
	maxAddonNameBytes = 63

	addonNameRule = "1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end"
	addonURLRule  = "an absolute https URL with a host and a path other than /, and no user, query or fragment: " +
		"write it as https://<host>:<port>/<path>"
)

// Validate checks one add-on entry on its own. Config.Validate also refuses
// duplicate names and identities and an identity that the caller allowlist
// admits.
func (a AddonConfig) Validate(field string) error {
	_, err := a.validate(field)
	return err
}

func (a AddonConfig) validate(field string) (callerauth.SPIFFEID, error) {
	if a.Name == "" {
		return callerauth.SPIFFEID{}, fmt.Errorf("%s.name is required: set it to %s", field, addonNameRule)
	}
	if err := validateAddonName(field+".name", a.Name); err != nil {
		return callerauth.SPIFFEID{}, err
	}
	if a.HealthURL == "" {
		return callerauth.SPIFFEID{}, fmt.Errorf("%s.health_url is required: set it to the add-on's https health address", field)
	}
	if err := validateAddonHealthURL(field+".health_url", a.HealthURL); err != nil {
		return callerauth.SPIFFEID{}, err
	}
	if a.SPIFFEID == "" {
		return callerauth.SPIFFEID{}, fmt.Errorf("%s.spiffe_id is required: set it to the add-on's SPIFFE ID in trust domain %s", field, callerauth.TrustDomain)
	}
	id, err := validateAddonSPIFFEID(field+".spiffe_id", a.SPIFFEID)
	if err != nil {
		return callerauth.SPIFFEID{}, err
	}
	if strings.TrimSpace(a.ClientCertFile) == "" {
		return callerauth.SPIFFEID{}, fmt.Errorf("%s.client_cert_file is required: set it to the path of the PEM certificate ES presents to the add-on", field)
	}
	if strings.TrimSpace(a.ClientKeyFile) == "" {
		return callerauth.SPIFFEID{}, fmt.Errorf("%s.client_key_file is required: set it to the path of the PEM private key of that certificate", field)
	}
	if strings.TrimSpace(a.RootCAFile) == "" {
		return callerauth.SPIFFEID{}, fmt.Errorf("%s.root_ca_file is required: "+
			"set it to the path of the PEM certificate authorities that may vouch for the add-on", field)
	}
	if err := timeoutlimit.Check(field+".timeout_seconds", a.TimeoutSeconds); err != nil {
		return callerauth.SPIFFEID{}, err
	}
	return id, nil
}

func validateAddonName(field string, name string) error {
	if len(name) > maxAddonNameBytes {
		return fmt.Errorf("%s must be %s", field, addonNameRule)
	}
	if name[0] == '-' || name[len(name)-1] == '-' {
		return fmt.Errorf("%s must be %s", field, addonNameRule)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' {
			return fmt.Errorf("%s must be %s", field, addonNameRule)
		}
	}
	return nil
}

func validateAddonHealthURL(field string, raw string) error {
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return fmt.Errorf("%s must be %s", field, addonURLRule)
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" ||
		parsed.Path == "" || parsed.Path == "/" || strings.ContainsAny(raw, "?#") {
		return fmt.Errorf("%s must be %s", field, addonURLRule)
	}
	return nil
}

func validateAddonSPIFFEID(field string, raw string) (callerauth.SPIFFEID, error) {
	id, err := callerauth.ParseSPIFFEID(raw)
	if err != nil {
		if errors.Is(err, callerauth.ErrWorkloadIdentity) {
			return callerauth.SPIFFEID{}, fmt.Errorf("%s must not be a workload identity: "+
				"workload identities are never callers, so choose an add-on identity outside workload/", field)
		}
		if errors.Is(err, callerauth.ErrForeignTrustDomain) {
			return callerauth.SPIFFEID{}, fmt.Errorf("%s must be in trust domain %s: use an identity of this trust domain", field, callerauth.TrustDomain)
		}
		return callerauth.SPIFFEID{}, fmt.Errorf("%s must be a SPIFFE ID with a path in trust domain %s: "+
			"write it as spiffe://%s/<path>", field, callerauth.TrustDomain, callerauth.TrustDomain)
	}
	return id, nil
}

func (c Config) validateAddons() error {
	names := map[string]int{}
	identities := map[string]int{}
	for i, addon := range c.Addons {
		field := fmt.Sprintf("addons[%d]", i)
		id, err := addon.validate(field)
		if err != nil {
			return err
		}
		if previous, ok := names[addon.Name]; ok {
			return fmt.Errorf("%s.name must be unique: it duplicates addons[%d].name, so give each add-on a different name", field, previous)
		}
		names[addon.Name] = i
		if previous, ok := identities[addon.SPIFFEID]; ok {
			return fmt.Errorf("%s.spiffe_id must be unique: it duplicates addons[%d].spiffe_id, so give each add-on a different spiffe_id", field, previous)
		}
		identities[addon.SPIFFEID] = i
		if callerallowlist.MatchesAny(id, c.Authorization.AllowedSPIFFEPathPrefixes) {
			return fmt.Errorf("%s.spiffe_id must not match authorization.allowed_spiffe_path_prefixes: "+
				"an add-on faces runs and must never be able to submit, read or cancel one, so choose an identity outside those prefixes", field)
		}
	}
	return nil
}
