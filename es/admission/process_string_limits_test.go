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
