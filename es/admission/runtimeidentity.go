package admission

import (
	"fmt"
	"strings"
)

const (
	// The environment variable and the container folder the runtime identity
	// helper (es/runtimehelper) uses. No run gets the helper, so no job has
	// either. Both stay reserved: a caller can neither set the variable nor
	// mount over the folder.
	runtimeIdentityEndpointEnvKey = "EXEC_WORKLOAD_IDENTITY_ENDPOINT"
	runtimeIdentityWorkspaceRoot  = "/run/es-runtime-identity"
)

func ValidateReservedRuntimePaths(targetPaths []string) error {
	for _, targetPath := range targetPaths {
		normalized := strings.TrimSpace(targetPath)
		if normalized == "" {
			continue
		}
		for _, reservedPath := range reservedExecutionRuntimePaths() {
			if runtimePathsOverlap(normalized, reservedPath) {
				return fmt.Errorf("runtime mount target paths must not overlap reserved runtime paths")
			}
		}
	}
	return nil
}

func runtimePathsOverlap(first string, second string) bool {
	return first == second ||
		strings.HasPrefix(first, second+"/") ||
		strings.HasPrefix(second, first+"/")
}
