package admission

import (
	"net/http"
	"strings"
	"testing"
)

// A prepare or submit request names two digests, invocation.artifact_digest
// and invocation.derivation_spec_digest. ES admits each only as a labeled
// SHA-256 digest: "sha256:" and 64 lower-case hex digits, nothing more
// (labeledSHA256DigestPattern; surrounding white space is trimmed first). A
// value that is not one is refused with 400 invalid_request, with a message
// that names the field, on prepare and on submit alike, before ES asks ARS or
// Nomad anything and before it stages anything. These rows are near misses
// of a real digest, one rule of the pattern broken in each, so a check that
// widens any part of the pattern, or that one path skips, fails here (#119
// check 03 O1: only a value that looks like no digest at all was tested).
// They do not decide what happens to a real digest with white space around
// it: validation trims it, and the rest of prepare uses the value as sent.

// requestDigestNearMisses are values one rule away from a labeled SHA-256
// digest.
func requestDigestNearMisses() map[string]string {
	hex := strings.Repeat("0123456789abcdef", 4)
	return map[string]string{
		"empty":                              "",
		"the label alone":                    "sha256:",
		"63 hex digits":                      "sha256:" + hex[:63],
		"65 hex digits":                      "sha256:" + hex + "0",
		"32 hex digits":                      "sha256:" + hex[:32],
		"upper-case hex digits":              "sha256:" + strings.ToUpper(hex),
		"one upper-case hex digit":           "sha256:" + hex[:63] + "F",
		"a letter after f":                   "sha256:" + hex[:63] + "g",
		"an Arabic-Indic digit":              "sha256:" + hex[:63] + string(rune(0x0663)),
		"a full-width digit":                 "sha256:" + hex[:63] + string(rune(0xFF10)),
		"an upper-case label":                "SHA256:" + hex,
		"another algorithm":                  "sha512:" + hex,
		"no colon after the label":           "sha256" + hex,
		"a dash after the label":             "sha256-" + hex,
		"a space after the colon":            "sha256: " + hex,
		"a space among the digits":           "sha256:" + hex[:32] + " " + hex[32:63],
		"text before the label":              "xsha256:" + hex,
		"text after the digits":              "sha256:" + hex + "x",
		"a NUL byte after the digits":        "sha256:" + hex + string(rune(0)),
		"a second digest after the first":    "sha256:" + hex + "sha256:" + hex,
		"a newline between label and digits": "sha256:\n" + hex,
	}
}

func TestPrepareAndSubmitRefuseRequestDigestsThatAreNotLabeledSHA256(t *testing.T) {
	fixture, payload := signedStaticScriptFixture(t)
	fields := []struct {
		name    string
		set     func(request *PrepareRequest, value string)
		message string
	}{
		{"artifact_digest", func(r *PrepareRequest, v string) { r.Invocation.ArtifactDigest = v }, "invocation.artifact_digest must be a labeled sha256 digest"},
		{"derivation_spec_digest", func(r *PrepareRequest, v string) { r.Invocation.DerivationSpecDigest = v }, "invocation.derivation_spec_digest must be a labeled sha256 digest"},
	}
	run := func(t *testing.T, operation string, change func(*PrepareRequest)) (*Error, *signedPayloadHandler, *nomadRegistrationLog, string, string) {
		t.Helper()
		service, stagingRoot, resultsRoot := newAdmissionTestService(t, fixture)
		handler := newSignedPayloadHandler(t, fixture, payload)
		service.arsClient = newResolvedPlanDependencyClient(t, handler)
		nomad := &nomadRegistrationLog{}
		service.nomadClient = newCountingNomadClient(t, nomad)
		request := fixture.prepareRequest()
		if change != nil {
			change(&request)
		}
		if operation == "submit" {
			request.Mode = ExecutionModeAsync
			result, err := service.Submit(testCallerContext(), request)
			if err == nil && !result.Submitted {
				t.Fatalf("submit returned no error and no run: %+v", result)
			}
			return err, handler, nomad, stagingRoot, resultsRoot
		}
		_, err := service.Prepare(testCallerContext(), request)
		return err, handler, nomad, stagingRoot, resultsRoot
	}

	for _, operation := range []string{"prepare", "submit"} {
		// Control: the same service admits the fixture's own request, so a
		// refusal below comes from the digest the row changed.
		if err, handler, nomad, _, _ := run(t, operation, nil); err != nil || handler.log.requests() == 0 || (operation == "submit" && nomad.count() != 1) {
			t.Fatalf("control, %s: the fixture's own request was not admitted: %+v (ARS requests %d, Nomad registrations %d)", operation, err, handler.log.requests(), nomad.count())
		}
		for _, field := range fields {
			for name, value := range requestDigestNearMisses() {
				t.Run(operation+"/"+field.name+"/"+name, func(t *testing.T) {
					err, handler, nomad, stagingRoot, resultsRoot := run(t, operation, func(r *PrepareRequest) { field.set(r, value) })
					if err == nil || err.Status != http.StatusBadRequest || err.Code != "invalid_request" || err.Message != field.message {
						t.Fatalf("%s with %s %q: got %+v, want 400 invalid_request %q", operation, field.name, value, err, field.message)
					}
					if n := handler.log.requests(); n != 0 {
						t.Fatalf("%s with %s %q asked ARS %d time(s) before refusing it", operation, field.name, value, n)
					}
					assertNoRunEffects(t, nomad, stagingRoot, resultsRoot)
				})
			}
		}
	}
}

// Every lower-case hex digit is accepted in both digests, so a check that
// leaves one out fails here.
func TestValidatePrepareRequestAcceptsEveryLowerCaseHexDigitInBothDigests(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	request := fixture.prepareRequest()
	every := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	request.Invocation.ArtifactDigest = every
	request.Invocation.DerivationSpecDigest = every
	if err := validatePrepareRequest(&request); err != nil {
		t.Fatalf("%q refused: %+v", every, err)
	}
}
