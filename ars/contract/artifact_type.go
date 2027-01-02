package contract

import "fmt"

// MaxArtifactTypeBytes is the longest artifact type AGS publishes and ARS
// registers: 128 characters.
const MaxArtifactTypeBytes = 128

var artifactTypeRuleError = fmt.Errorf(
	"artifact.artifact_type must be 1 to %d characters from A-Z, a-z, 0-9, \".\", \"_\", \"+\", \"/\" and \"-\"",
	MaxArtifactTypeBytes,
)

// ValidateArtifactType checks the artifact type rule of AGS and ARS: 1 to 128
// characters from A-Z, a-z, 0-9, ".", "_", "+", "/" and "-". It is the one
// definition of that rule; AGS and ARS trim surrounding white space from the
// value before they call it.
func ValidateArtifactType(artifactType string) error {
	if len(artifactType) < 1 || len(artifactType) > MaxArtifactTypeBytes {
		return artifactTypeRuleError
	}
	for i := 0; i < len(artifactType); i++ {
		b := artifactType[i]
		switch {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9':
		case b == '.' || b == '_' || b == '+' || b == '/' || b == '-':
		default:
			return artifactTypeRuleError
		}
	}
	return nil
}
