package evidence

import (
	"fmt"
	"strings"
)

type AuthorizationClaims struct {
	Derivation DerivationAuthorization `json:"derivation"`
}

type DerivationAuthorization struct {
	DerivationSpecDigest string `json:"derivation_spec_digest"`
	OutputID             string `json:"output_id"`
}

// MaxOutputIDBytes bounds a derivation's output_id. Nomad puts job meta in
// the environment of the run's processes, so without a bound a run whose
// output ID is longer than Linux takes there would be registered and never
// start. AGS refuses a publish with a longer output_id, and ES refuses a run
// request with one.
const MaxOutputIDBytes = 256

type canonicalAuthorizationClaims struct {
	Derivation canonicalDerivationAuthorization `json:"derivation"`
}

type canonicalDerivationAuthorization struct {
	DerivationSpecDigest string `json:"derivation_spec_digest"`
	OutputID             string `json:"output_id"`
}

func (a AuthorizationClaims) validate() error {
	requiredDigests := map[string]string{
		"claims.admission.authorization.derivation.derivation_spec_digest": a.Derivation.DerivationSpecDigest,
	}
	for field, digest := range requiredDigests {
		if err := validateDigest(strings.TrimSpace(digest)); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
	}

	requiredStrings := map[string]string{
		"claims.admission.authorization.derivation.output_id": a.Derivation.OutputID,
	}
	for field, value := range requiredStrings {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", field)
		}
	}

	return nil
}

func (a AuthorizationClaims) canonicalize() canonicalAuthorizationClaims {
	return canonicalAuthorizationClaims{
		Derivation: canonicalDerivationAuthorization{
			DerivationSpecDigest: strings.TrimSpace(a.Derivation.DerivationSpecDigest),
			OutputID:             strings.TrimSpace(a.Derivation.OutputID),
		},
	}
}
