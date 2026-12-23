package admission

import (
	"fmt"
	"net/http"
	"strings"

	esconfig "execution-substrate/es/config"
)

const (
	runtimeProfileAnnotationKey       = "execution_substrate.runtime_profile"
	runtimeProfileDefaultStaticScript = "static-script/default"
)

type executionRuntimeProfile struct {
	name  string
	image string
}

func (s *Service) validateRuntimeProfileForPrepare(req PrepareRequest) *Error {
	_, err := resolveExecutionRuntimeProfile(s.cfg.Execution, req)
	return err
}

func resolveExecutionRuntimeProfile(cfg esconfig.ExecutionConfig, req PrepareRequest) (executionRuntimeProfile, *Error) {
	requested := strings.TrimSpace(req.Invocation.Annotations[runtimeProfileAnnotationKey])
	if requested == "" {
		return executionRuntimeProfile{
			name:  runtimeProfileDefaultStaticScript,
			image: strings.TrimSpace(cfg.BaseImage),
		}, nil
	}

	return executionRuntimeProfile{}, unsupportedRuntimeProfileError(fmt.Sprintf("unsupported runtime profile %q", requested))
}

func unsupportedRuntimeProfileError(message string) *Error {
	return &Error{
		Status:  http.StatusBadRequest,
		Code:    codeUnsupportedRuntimeProfile,
		Message: message,
	}
}
