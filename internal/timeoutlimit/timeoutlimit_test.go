package timeoutlimit_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	agsconfig "execution-substrate/ags/config"
	arsconfig "execution-substrate/ars/config"
	egsconfig "execution-substrate/egs/config"
	esconfig "execution-substrate/es/config"
)

// validate reads document as one service's configuration and checks it.
func validate[C interface{ Validate() error }](document string) error {
	var config C
	if err := json.Unmarshal([]byte(document), &config); err != nil {
		return err
	}
	return config.Validate()
}

func TestServicesLimitTheirHTTPTimeouts(t *testing.T) {
	fields := []string{"read_timeout_seconds", "write_timeout_seconds", "shutdown_timeout_seconds"}
	for name, check := range map[string]func(string) error{
		"AGS": validate[agsconfig.Config],
		"ARS": validate[arsconfig.Config],
		"EGS": validate[egsconfig.Config],
		"ES":  validate[esconfig.Config],
	} {
		for changed, field := range fields {
			for seconds, want := range map[int]string{
				-1:   "must be greater than 0",
				0:    "must be greater than 0",
				1:    "",
				3600: "",
				3601: "is 3601, above the limit of 3600: lower it",
				// So many seconds are 0 as a time.Duration.
				36028797018963968: "is 36028797018963968, above the limit of 3600: lower it",
			} {
				values := []int{5, 5, 5}
				values[changed] = seconds
				err := check(fmt.Sprintf(`{"http": {"bind_address": "127.0.0.1", "port": 1, "%s": %d, "%s": %d, "%s": %d}}`,
					fields[0], values[0], fields[1], values[1], fields[2], values[2]))
				// The rest of the configuration is missing, and the services
				// look at it after the timeouts.
				if err == nil || want == "" && strings.Contains(err.Error(), "timeout") || want != "" && err.Error() != "http."+field+" "+want {
					t.Errorf("%s with http.%s = %d: %v, want %q", name, field, seconds, err, want)
				}
			}
		}
	}
}
