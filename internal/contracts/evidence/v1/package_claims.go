package evidencev1

import (
	"encoding/json"
	"fmt"
	"strings"
)

type PackageClaims struct {
	Identity    ArtifactIdentity `json:"identity"`
	Publication Publication      `json:"publication"`
}

// ArtifactIdentity is claims.package.identity. ArtifactDigest is derived
// from the other four facts by DeriveArtifactDigest, so an artifact's digest
// names its publisher: the same payload, type and intent published by two
// publishers are two artifacts. PublisherPrincipal is the SPIFFE ID of the
// caller that published the artifact, the same value as
// claims.package.publication.invoker.principal.
type ArtifactIdentity struct {
	ArtifactDigest     string `json:"artifact_digest"`
	PayloadDigest      string `json:"payload_digest"`
	ArtifactType       string `json:"artifact_type"`
	IntentDigest       string `json:"intent_digest"`
	PublisherPrincipal string `json:"publisher_principal"`
}

type Publication struct {
	BuilderService  string           `json:"builder_service"`
	Invoker         Invoker          `json:"invoker"`
	PolicyDecisions []PolicyDecision `json:"policy_decisions"`
	BuildLogDigest  string           `json:"build_log_digest"`
}

type Invoker struct {
	Service   string `json:"service"`
	Principal string `json:"principal"`
}

type PolicyDecision struct {
	Rule   string `json:"rule"`
	Result string `json:"result"`
}

type canonicalPackageClaims struct {
	Identity    canonicalArtifactIdentity `json:"identity"`
	Publication canonicalPublication      `json:"publication"`
}

type canonicalArtifactIdentity struct {
	ArtifactDigest     string `json:"artifact_digest"`
	PayloadDigest      string `json:"payload_digest"`
	ArtifactType       string `json:"artifact_type"`
	IntentDigest       string `json:"intent_digest"`
	PublisherPrincipal string `json:"publisher_principal"`
}

type canonicalInvoker struct {
	Service   string `json:"service"`
	Principal string `json:"principal"`
}

type canonicalDecision struct {
	Rule   string `json:"rule"`
	Result string `json:"result"`
}

type canonicalPublication struct {
	BuilderService  string              `json:"builder_service"`
	Invoker         canonicalInvoker    `json:"invoker"`
	PolicyDecisions []canonicalDecision `json:"policy_decisions"`
	BuildLogDigest  string              `json:"build_log_digest"`
}

func NewArtifactIdentity(payloadDigest string, artifactType string, intentDigest string, publisherPrincipal string) (ArtifactIdentity, error) {
	artifactDigest, err := DeriveArtifactDigest(payloadDigest, artifactType, intentDigest, publisherPrincipal)
	if err != nil {
		return ArtifactIdentity{}, err
	}
	return ArtifactIdentity{
		ArtifactDigest:     artifactDigest,
		PayloadDigest:      strings.TrimSpace(payloadDigest),
		ArtifactType:       strings.TrimSpace(artifactType),
		IntentDigest:       strings.TrimSpace(intentDigest),
		PublisherPrincipal: strings.TrimSpace(publisherPrincipal),
	}, nil
}

// DeriveArtifactDigest is the artifact identity rule of claims schema v2: the
// SHA-256 of the canonical JSON of the schema version, the payload digest,
// the artifact type, the intent digest and the publisher principal. The
// publisher is part of the digest so that no publisher can take or block
// another publisher's artifact digest (.docs/system_overview/contracts.md,
// sections 3 and 5).
func DeriveArtifactDigest(payloadDigest string, artifactType string, intentDigest string, publisherPrincipal string) (string, error) {
	trimmedPayloadDigest := strings.TrimSpace(payloadDigest)
	trimmedArtifactType := strings.TrimSpace(artifactType)
	trimmedIntentDigest := strings.TrimSpace(intentDigest)
	trimmedPublisherPrincipal := strings.TrimSpace(publisherPrincipal)

	if err := validateDigest(trimmedPayloadDigest); err != nil {
		return "", fmt.Errorf("package identity payload_digest: %w", err)
	}
	if trimmedArtifactType == "" {
		return "", fmt.Errorf("package identity artifact_type is required")
	}
	if err := validateDigest(trimmedIntentDigest); err != nil {
		return "", fmt.Errorf("package identity intent_digest: %w", err)
	}
	if trimmedPublisherPrincipal == "" {
		return "", fmt.Errorf("package identity publisher_principal is required")
	}

	type packageIdentityProjection struct {
		SchemaVersion      string `json:"schema_version"`
		PayloadDigest      string `json:"payload_digest"`
		ArtifactType       string `json:"artifact_type"`
		IntentDigest       string `json:"intent_digest"`
		PublisherPrincipal string `json:"publisher_principal"`
	}

	canonical, err := json.Marshal(packageIdentityProjection{
		SchemaVersion:      Version,
		PayloadDigest:      trimmedPayloadDigest,
		ArtifactType:       trimmedArtifactType,
		IntentDigest:       trimmedIntentDigest,
		PublisherPrincipal: trimmedPublisherPrincipal,
	})
	if err != nil {
		return "", err
	}
	return ContentDigest(canonical), nil
}

func (p PackageClaims) validate() error {
	requiredDigests := map[string]string{
		"claims.package.identity.artifact_digest":     p.Identity.ArtifactDigest,
		"claims.package.identity.payload_digest":      p.Identity.PayloadDigest,
		"claims.package.identity.intent_digest":       p.Identity.IntentDigest,
		"claims.package.publication.build_log_digest": p.Publication.BuildLogDigest,
	}
	for field, digest := range requiredDigests {
		if err := validateDigest(strings.TrimSpace(digest)); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
	}

	derivedArtifactDigest, err := DeriveArtifactDigest(p.Identity.PayloadDigest, p.Identity.ArtifactType, p.Identity.IntentDigest, p.Identity.PublisherPrincipal)
	if err != nil {
		return err
	}
	if strings.TrimSpace(p.Identity.ArtifactDigest) != derivedArtifactDigest {
		return fmt.Errorf("claims.package.identity.artifact_digest must match the derived package identity digest")
	}
	if strings.TrimSpace(p.Identity.PublisherPrincipal) != strings.TrimSpace(p.Publication.Invoker.Principal) {
		return fmt.Errorf("claims.package.identity.publisher_principal must equal claims.package.publication.invoker.principal")
	}

	requiredStrings := map[string]string{
		"claims.package.identity.artifact_type":        p.Identity.ArtifactType,
		"claims.package.publication.builder_service":   p.Publication.BuilderService,
		"claims.package.publication.invoker.service":   p.Publication.Invoker.Service,
		"claims.package.publication.invoker.principal": p.Publication.Invoker.Principal,
	}
	for field, value := range requiredStrings {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", field)
		}
	}

	return nil
}

func (p PackageClaims) canonicalize() canonicalPackageClaims {
	decisions := normalizePolicyDecisions(p.Publication.PolicyDecisions)
	canonicalDecisions := make([]canonicalDecision, 0, len(decisions))
	for _, decision := range decisions {
		canonicalDecisions = append(canonicalDecisions, canonicalDecision{
			Rule:   strings.TrimSpace(decision.Rule),
			Result: strings.TrimSpace(decision.Result),
		})
	}

	return canonicalPackageClaims{
		Identity: canonicalArtifactIdentity{
			ArtifactDigest:     strings.TrimSpace(p.Identity.ArtifactDigest),
			PayloadDigest:      strings.TrimSpace(p.Identity.PayloadDigest),
			ArtifactType:       strings.TrimSpace(p.Identity.ArtifactType),
			IntentDigest:       strings.TrimSpace(p.Identity.IntentDigest),
			PublisherPrincipal: strings.TrimSpace(p.Identity.PublisherPrincipal),
		},
		Publication: canonicalPublication{
			BuilderService: strings.TrimSpace(p.Publication.BuilderService),
			Invoker: canonicalInvoker{
				Service:   strings.TrimSpace(p.Publication.Invoker.Service),
				Principal: strings.TrimSpace(p.Publication.Invoker.Principal),
			},
			PolicyDecisions: canonicalDecisions,
			BuildLogDigest:  strings.TrimSpace(p.Publication.BuildLogDigest),
		},
	}
}
