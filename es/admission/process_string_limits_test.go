package admission

import (
	"net/http"
	"strings"
	"testing"
)

// Linux starts a program with no single argument, and no single environment
// entry, of more than 131,071 bytes. The numbers are spelled out here, so a
// changed constant fails.
func TestSubmitRefusesAnArgumentOrEnvironmentEntryLinuxCannotStartAProgramWith(t *testing.T) {
	const (
		argvTooLong = "invocation.argv has an argument longer than 131071 bytes, which Linux cannot start a program with: put the data in a mount"
		envTooLong  = "environment entry APP_MODE is longer than 131071 bytes, which Linux cannot start a program with: put the value in a mount"
	)
	argv := func(values ...string) func(*PrepareRequest) {
		return func(r *PrepareRequest) { r.Invocation.Argv = values }
	}
	env := func(value string) func(*PrepareRequest) {
		return func(r *PrepareRequest) { r.Invocation.Env = map[string]string{"APP_MODE": value} }
	}
	// "APP_MODE=" is 9 bytes of the entry.
	for _, test := range []struct {
		name string
		set  func(*PrepareRequest)
		want string
	}{
		{name: "argument of 131071 bytes", set: argv("x", strings.Repeat("a", 131071))},
		{name: "argument of 131072 bytes", set: argv("x", strings.Repeat("a", 131072)), want: argvTooLong},
		{name: "first argument of 131072 bytes", set: argv(strings.Repeat("a", 131072), "x"), want: argvTooLong},
		{name: "argument of 131072 bytes in half as many letters", set: argv(strings.Repeat("é", 65536)), want: argvTooLong},
		{name: "two arguments that are longer together", set: argv(strings.Repeat("a", 100000), strings.Repeat("b", 100000))},
		{name: "environment entry of 131071 bytes", set: env(strings.Repeat("v", 131062))},
		{name: "environment entry of 131072 bytes", set: env(strings.Repeat("v", 131063)), want: envTooLong},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, payload := nomadStringsFixture(t, "", "")
			request := fixture.prepareRequest()
			test.set(&request)
			result, err, bodies := nomadStringsSubmit(t, fixture, payload, request)
			if test.want == "" {
				if err != nil || !result.Submitted || len(bodies) != 1 {
					t.Fatalf("at the limit: result=%+v err=%+v, %d Nomad requests", result, err, len(bodies))
				}
				return
			}
			assertAdmissionError(t, err, http.StatusBadRequest, codeInvalidRequest)
			if err.Message != test.want {
				t.Fatalf("message %q, want %q", err.Message, test.want)
			}
			if len(bodies) != 0 {
				t.Fatalf("the refused Submit reached Nomad %d times", len(bodies))
			}
		})
	}
}

// An output ID goes to the workload's environment as job meta, so it has a
// limit too: the 256 bytes of the keyed path.
func TestPrepareAndSubmitLimitTheOutputID(t *testing.T) {
	const tooLong = "invocation.output_id is longer than 256 bytes: publish the artifact with a shorter output_id"
	for _, test := range []struct {
		name, outputID, want string
	}{
		{name: "256 bytes", outputID: strings.Repeat("o", 256)},
		{name: "257 bytes", outputID: strings.Repeat("o", 257), want: tooLong},
		{name: "256 bytes in half as many letters", outputID: strings.Repeat("é", 128)},
		{name: "257 bytes in fewer letters", outputID: strings.Repeat("é", 128) + "o", want: tooLong},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The signed evidence names the same output ID.
			fixture, payload := nomadStringsFixture(t, "", test.outputID)
			request := fixture.prepareRequest()
			request.Invocation.OutputID = test.outputID
			result, submitErr, bodies := nomadStringsSubmit(t, fixture, payload, request)

			service, _, _ := newAdmissionTestService(t, fixture)
			reads := 0
			artifacts := resolvedPlanArtifactHandler(t, fixture, payload, nil)
			service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads++
				artifacts.ServeHTTP(w, r)
			}))
			_, prepareErr := service.Prepare(testCallerContext(), request)
			if test.want == "" {
				if submitErr != nil || !result.Submitted || len(bodies) != 1 || prepareErr != nil || reads == 0 {
					t.Fatalf("at the limit: submit %+v %+v, %d Nomad requests; prepare %+v, %d artifact reads", result, submitErr, len(bodies), prepareErr, reads)
				}
				return
			}
			for _, err := range []*Error{submitErr, prepareErr} {
				assertAdmissionError(t, err, http.StatusBadRequest, codeInvalidRequest)
				if err.Message != test.want {
					t.Fatalf("message %q, want %q", err.Message, test.want)
				}
			}
			if len(bodies) != 0 || reads != 0 {
				t.Fatalf("the refused request reached Nomad %d times and the artifact registry %d times", len(bodies), reads)
			}
		})
	}
}
