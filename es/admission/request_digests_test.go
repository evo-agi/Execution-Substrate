package admission

import (
	"net/http"
	"strings"
	"testing"
)

// A prepare or submit request names two digests, invocation.artifact_digest
// and invocation.derivation_spec_digest. ES admits each only as a labeled
// SHA-256 digest: "sha256:" and 64 lower-case hex digits, nothing more
// (labeledSHA256DigestPattern), with no white space before or after. A
// value that is not one is refused with 400 invalid_request, with a message
// that names the field, on prepare and on submit alike, before ES asks ARS or
// Nomad anything and before it stages anything. The rows below are near
// misses of a real digest, one rule of the pattern broken in each, a real
// digest on one line of two among them (so "^" and "$" must mean the whole
// value). The digit class is pinned by enumeration, not by these examples:
// TestValidatePrepareRequestRefusesEveryOtherCharacterAtEachDigitPosition
// refuses every other ASCII character, and a few others, at the first, a
// middle and the last digit. So a check that widens any part of the pattern,
// or that one path skips, fails here (#119 check 03 O1: only a value that
// looks like no digest at all was tested; check 01 of #128: no multi-line
// row, and the class pinned only by example). A real digest with a blank
// before it, a blank after it or a line end after it is one of those near
// misses and is refused the same way.

// requestDigestNearMisses are values one rule away from a labeled SHA-256
// digest.
func requestDigestNearMisses() map[string]string {
	hex := strings.Repeat("0123456789abcdef", 4)
	digest := "sha256:" + hex
	return map[string]string{
		"empty":                                             "",
		"the label alone":                                   "sha256:",
		"63 hex digits":                                     "sha256:" + hex[:63],
		"65 hex digits":                                     "sha256:" + hex + "0",
		"32 hex digits":                                     "sha256:" + hex[:32],
		"upper-case hex digits":                             "sha256:" + strings.ToUpper(hex),
		"one upper-case hex digit":                          "sha256:" + hex[:63] + "F",
		"a letter after f":                                  "sha256:" + hex[:63] + "g",
		"an Arabic-Indic digit":                             "sha256:" + hex[:63] + string(rune(0x0663)),
		"a full-width digit":                                "sha256:" + hex[:63] + string(rune(0xFF10)),
		"an upper-case label":                               "SHA256:" + hex,
		"another algorithm":                                 "sha512:" + hex,
		"no colon after the label":                          "sha256" + hex,
		"a dash after the label":                            "sha256-" + hex,
		"a space after the colon":                           "sha256: " + hex,
		"a space among the digits":                          "sha256:" + hex[:32] + " " + hex[32:63],
		"text before the label":                             "xsha256:" + hex,
		"text after the digits":                             "sha256:" + hex + "x",
		"a NUL byte after the digits":                       "sha256:" + hex + string(rune(0)),
		"a second digest after the first":                   "sha256:" + hex + "sha256:" + hex,
		"a newline between label and digits":                "sha256:\n" + hex,
		"a digest on the first of two lines":                "sha256:" + hex + "\nx",
		"a digest on the second of two lines":               "x\nsha256:" + hex,
		"a blank before the label":                          " " + digest,
		"a blank after the digits":                          digest + " ",
		"a line end after the digits":                       digest + "\n",
		"a tab before the label":                            "\t" + digest,
		"a tab after the digits":                            digest + "\t",
		"a carriage return and a line end after the digits": digest + "\r\n",
		"a slash as the first digit":                        "sha256:/" + hex[1:],
		"a percent sign as a middle digit":                  "sha256:" + hex[:31] + "%" + hex[32:],
		"a dollar sign as the last digit":                   "sha256:" + hex[:63] + "$",
	}
}

// A mount's source.artifact_digest is validated like the invocation's two
// digests, and a padded one is refused with the same status, code and
// message as another malformed digest in that field, on prepare and on
// submit alike, before the payload or any mount artifact is read, anything
// is staged or Nomad is contacted.
func TestPrepareAndSubmitRefuseAPaddedMountDigest(t *testing.T) {
	base, signed := signedStaticScriptFixture(t)
	fixture := base.withMountTargets(t, "/execution/mounts/config")
	archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "config.txt", body: []byte("signed mount"), typeflag: '0', mode: 0o644})
	mount := fixture.withPayload(t, archive)
	digest := mount.discovery.Artifact.ArtifactDigest
	request := baseCallerDeclarationRequest(fixture)
	request.Invocation.Mounts = []RuntimeMount{{
		Source:     MountSource{ArtifactDigest: digest},
		TargetPath: "/execution/mounts/config",
		ReadOnly:   true,
	}}
	harness := callerDeclarationHarness{t: t, fixture: fixture, payload: signed, mount: &mount, archive: archive}
	harness.run(cloneCallerDeclarationRequest(request)).admitted(t)

	message := "mount source.artifact_digest must be a labeled sha256 digest"
	harness.run(func() PrepareRequest {
		request := cloneCallerDeclarationRequest(request)
		request.Invocation.Mounts[0].Source.ArtifactDigest = "sha256:not-a-digest"
		return request
	}()).refusedBeforeAnyEffect(t, message)
	for name, padded := range map[string]string{
		"blank before":   " " + digest,
		"blank after":    digest + " ",
		"line end after": digest + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			request := cloneCallerDeclarationRequest(request)
			request.Invocation.Mounts[0].Source.ArtifactDigest = padded
			harness.run(request).refusedBeforeAnyEffect(t, message)
		})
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

// Every character other than 0-9 and a-f is refused as a digit of either
// digest: each ASCII character, and a few others (non-ASCII digits, letters
// and white space, a byte-order mark), at every one of the 64 digits. With the
// rows above, the digit class is pinned at each of its edges and at every
// position, not only by the examples there, so a check that widens the class
// at one position alone fails here. validatePrepareRequest is the
// check behind both prepare and submit: the test above shows each refuses
// with its messages before asking ARS or Nomad anything.
func TestValidatePrepareRequestRefusesEveryOtherCharacterAtEachDigitPosition(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	if request := fixture.prepareRequest(); validatePrepareRequest(&request) != nil {
		t.Fatalf("control: the fixture's own request is refused: %+v", validatePrepareRequest(&request))
	}
	hex := strings.Repeat("0123456789abcdef", 4)
	var others []rune
	for r := rune(0); r < 0x80; r++ {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			others = append(others, r)
		}
	}
	if len(others) != 128-16 {
		t.Fatalf("%d ASCII characters outside 0-9a-f, want 112", len(others))
	}
	others = append(others, 0x80, 0x85, 0xA0, 0x0663, 0x2007, 0xFF10, 0xFF41, 0x212A, 0xFEFF)
	fields := []struct {
		name    string
		set     func(request *PrepareRequest, value string)
		message string
	}{
		{"artifact_digest", func(r *PrepareRequest, v string) { r.Invocation.ArtifactDigest = v }, "invocation.artifact_digest must be a labeled sha256 digest"},
		{"derivation_spec_digest", func(r *PrepareRequest, v string) { r.Invocation.DerivationSpecDigest = v }, "invocation.derivation_spec_digest must be a labeled sha256 digest"},
	}
	refused := 0
	for _, field := range fields {
		for position := 0; position < 64; position++ {
			for _, r := range others {
				value := "sha256:" + hex[:position] + string(r) + hex[position+1:]
				request := fixture.prepareRequest()
				field.set(&request, value)
				err := validatePrepareRequest(&request)
				if err == nil || err.Status != http.StatusBadRequest || err.Code != "invalid_request" || err.Message != field.message {
					t.Errorf("%s with %U as digit %d (%q): got %+v, want 400 invalid_request %q", field.name, r, position, value, err, field.message)
					continue
				}
				refused++
			}
		}
	}
	if want := 2 * 64 * (112 + 9); refused != want {
		t.Fatalf("%d values refused, want %d", refused, want)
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
