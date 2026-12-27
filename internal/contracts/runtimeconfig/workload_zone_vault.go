package runtimeconfig

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var labeledSHA256DigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// WorkloadZoneVaultConfigRef identifies the current workload-zone Vault config
// blob without making ACS or ARS the semantic owner of the config itself.
type WorkloadZoneVaultConfigRef struct {
	Digest string `json:"digest"`
}

func (r WorkloadZoneVaultConfigRef) Normalized() WorkloadZoneVaultConfigRef {
	return WorkloadZoneVaultConfigRef{
		Digest: strings.TrimSpace(r.Digest),
	}
}

func (r WorkloadZoneVaultConfigRef) Validate() error {
	normalized := r.Normalized()
	if normalized.Digest == "" {
		return fmt.Errorf("digest is required")
	}
	if !labeledSHA256DigestPattern.MatchString(normalized.Digest) {
		return fmt.Errorf("digest must be a labeled SHA-256 digest")
	}
	return nil
}

// WorkloadZoneVaultConfigBlob is the current stored blob shape for the named
// workload-zone Vault runtime config.
type WorkloadZoneVaultConfigBlob struct {
	VaultConfig WorkloadZoneVaultConfig `json:"vault_config"`
}

func (b WorkloadZoneVaultConfigBlob) Normalized() WorkloadZoneVaultConfigBlob {
	return WorkloadZoneVaultConfigBlob{
		VaultConfig: b.VaultConfig.Normalized(),
	}
}

func (b WorkloadZoneVaultConfigBlob) Validate() error {
	if err := b.VaultConfig.Validate(); err != nil {
		return fmt.Errorf("vault_config: %w", err)
	}
	return nil
}

// WorkloadZoneVaultConfig is the current runtime-config meaning ES consumes
// from the workload-zone Vault blob.
type WorkloadZoneVaultConfig struct {
	Address     string `json:"address"`
	AuthMount   string `json:"auth_mount"`
	AuthRole    string `json:"auth_role"`
	JWTAudience string `json:"jwt_audience"`
	CABundlePEM string `json:"ca_bundle_pem,omitempty"`
}

func (c WorkloadZoneVaultConfig) Normalized() WorkloadZoneVaultConfig {
	return WorkloadZoneVaultConfig{
		Address:     strings.TrimSpace(c.Address),
		AuthMount:   strings.TrimSpace(c.AuthMount),
		AuthRole:    strings.TrimSpace(c.AuthRole),
		JWTAudience: strings.TrimSpace(c.JWTAudience),
		CABundlePEM: strings.TrimSpace(c.CABundlePEM),
	}
}

func (c WorkloadZoneVaultConfig) Validate() error {
	normalized := c.Normalized()
	if normalized.Address == "" {
		return fmt.Errorf("workload-zone vault address is required")
	}
	if err := validateWorkloadZoneVaultAddress(normalized.Address); err != nil {
		return err
	}
	if normalized.AuthMount == "" {
		return fmt.Errorf("workload-zone vault auth mount is required")
	}
	if normalized.AuthRole == "" {
		return fmt.Errorf("workload-zone vault auth role is required")
	}
	if normalized.JWTAudience == "" {
		return fmt.Errorf("workload-zone vault jwt audience is required")
	}
	if normalized.CABundlePEM != "" {
		if err := validatePEMCertificateBundle(normalized.CABundlePEM); err != nil {
			return fmt.Errorf("workload-zone vault ca_bundle_pem: %w", err)
		}
	}
	return nil
}

func validateWorkloadZoneVaultAddress(address string) error {
	parsed, err := url.Parse(address)
	if err != nil {
		if strings.HasPrefix(strings.ToLower(address), "https://") && strings.Contains(err.Error(), "invalid port") {
			return fmt.Errorf("workload-zone vault address port must be a number from 1 to 65535, or leave the port out")
		}
		return fmt.Errorf("workload-zone vault address must be a valid absolute https URL")
	}
	if parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("workload-zone vault address must be a valid absolute https URL")
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return fmt.Errorf("workload-zone vault address must include a host name, such as https://vault.example:8200")
	}
	if strings.ContainsAny(hostname, "<>") {
		return fmt.Errorf("workload-zone vault address must have the real host name in place of <...>")
	}
	if strings.HasPrefix(parsed.Host, "[") {
		addr, err := netip.ParseAddr(hostname)
		if err != nil || !addr.Is6() || addr.Zone() != "" || strings.Contains(hostname, "%") {
			return fmt.Errorf("workload-zone vault address must have a host name of letters, digits, '.', '-' and '_', or an IPv6 address in brackets")
		}
	} else {
		for _, r := range hostname {
			if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
				return fmt.Errorf("workload-zone vault address must have a host name of letters, digits, '.', '-' and '_', or an IPv6 address in brackets")
			}
		}
	}
	if parsed.User != nil {
		return fmt.Errorf("workload-zone vault address must not include a user name or password; write https://vault.example:8200")
	}
	port := parsed.Port()
	if (port == "" && strings.HasSuffix(parsed.Host, ":")) || (port != "" && !validWorkloadZoneVaultAddressPort(port)) {
		return fmt.Errorf("workload-zone vault address port must be a number from 1 to 65535, or leave the port out")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return fmt.Errorf("workload-zone vault address must not include a query; write https://vault.example:8200")
	}
	if strings.Contains(address, "#") {
		return fmt.Errorf("workload-zone vault address must not include a fragment; write https://vault.example:8200")
	}
	segments := strings.Split(strings.TrimSuffix(parsed.Path, "/"), "/")
	if segments[len(segments)-1] == "v1" {
		return fmt.Errorf("workload-zone vault address must not end in /v1 or /v1/; leave /v1 out")
	}
	return nil
}

// validWorkloadZoneVaultAddressPort checks the digits-only port url.Parse accepted.
func validWorkloadZoneVaultAddressPort(port string) bool {
	if len(port) > 1 && port[0] == '0' {
		return false
	}
	number := 0
	for i := 0; i < len(port); i++ {
		number = number*10 + int(port[i]-'0')
		if number > 65535 {
			return false
		}
	}
	return number > 0
}

func validatePEMCertificateBundle(bundle string) error {
	remaining := []byte(strings.TrimSpace(bundle))
	certificates := 0
	for len(remaining) > 0 {
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil {
			return fmt.Errorf("must contain only PEM certificate blocks")
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("must contain only CERTIFICATE blocks")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("invalid certificate block: %w", err)
		}
		certificates++
		remaining = []byte(strings.TrimSpace(string(remaining)))
	}
	if certificates == 0 {
		return fmt.Errorf("must contain at least one certificate")
	}
	return nil
}
