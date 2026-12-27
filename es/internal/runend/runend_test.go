package runend

import (
	"strings"
	"testing"
)

const (
	runIDForTest      = "run-0123456789abcdef"
	allocationForTest = "8e2c0f3a-0000-4000-8000-000000000001"
)

func TestARecordIsReadBackAsItWasWritten(t *testing.T) {
	for exitCode, want := range map[int]string{
		0:   `{"schema":{"name":"execution-substrate.run-end","version":"v1"},"run_id":"run-0123456789abcdef","allocation_id":"8e2c0f3a-0000-4000-8000-000000000001","exit_code":0}` + "\n",
		255: `{"schema":{"name":"execution-substrate.run-end","version":"v1"},"run_id":"run-0123456789abcdef","allocation_id":"8e2c0f3a-0000-4000-8000-000000000001","exit_code":255}` + "\n",
	} {
		end := End{AllocationID: allocationForTest, ExitCode: exitCode}
		content, err := Format(runIDForTest, end)
		if err != nil || string(content) != want {
			t.Fatalf("the record of exit code %d is %q, %v; want %q", exitCode, content, err, want)
		}
		if got, err := Parse(content, runIDForTest); err != nil || got != end {
			t.Fatalf("%q reads as %+v, %v; want %+v", content, got, err, end)
		}
	}
	if FileName != "run-ended.json" {
		t.Fatalf("the record's file is %q", FileName)
	}
}

func TestARecordThatIsNotWholeOrNotOfTheRunIsRefused(t *testing.T) {
	whole, err := Format(runIDForTest, End{AllocationID: allocationForTest, ExitCode: 7})
	if err != nil {
		t.Fatal(err)
	}
	replace := func(old string, new string) string {
		t.Helper()
		if strings.Count(string(whole), old) != 1 {
			t.Fatalf("the record %q does not have one %q", whole, old)
		}
		return strings.Replace(string(whole), old, new, 1)
	}
	for name, test := range map[string]struct {
		content string
		want    string
	}{
		"empty":                       {"", "is not valid JSON"},
		"cut off":                     {string(whole[:len(whole)/2]), "is not valid JSON"},
		"null":                        {"null", `has the schema "" ""`},
		"text after it":               {string(whole) + "x", "has text after its end"},
		"a second record after it":    {string(whole) + string(whole), "has text after its end"},
		"a field that v1 has not":     {replace(`"exit_code"`, `"timed_out":true,"exit_code"`), `unknown field "timed_out"`},
		"another schema":              {replace("execution-substrate.run-end", "execution-substrate.run-start"), `has the schema "execution-substrate.run-start" "v1"`},
		"another version":             {replace(`"v1"`, `"v2"`), `has the schema "execution-substrate.run-end" "v2"`},
		"another run":                 {replace(runIDForTest, "run-fedcba9876543210"), `is about the run "run-fedcba9876543210"`},
		"no run":                      {replace(`"run_id":"`+runIDForTest+`",`, ""), `is about the run ""`},
		"no allocation":               {replace(`"allocation_id":"`+allocationForTest+`",`, ""), "names no allocation"},
		"an empty allocation":         {replace(allocationForTest, ""), "names no allocation"},
		"no exit code":                {replace(`,"exit_code":7`, ""), "has no exit code"},
		"an exit code that is null":   {replace(`:7`, ":null"), "has no exit code"},
		"an exit code that is text":   {replace(`:7`, `:"7"`), "is not valid JSON"},
		"an exit code of a fraction":  {replace(`:7`, ":7.5"), "is not valid JSON"},
		"an exit code below 0":        {replace(`:7`, ":-1"), "has the exit code -1"},
		"an exit code of 256":         {replace(`:7`, ":256"), "has the exit code 256"},
		"an exit code beyond any int": {replace(`:7`, ":18446744073709551616"), "is not valid JSON"},
	} {
		t.Run(name, func(t *testing.T) {
			if end, err := Parse([]byte(test.content), runIDForTest); err == nil || !strings.Contains(err.Error(), test.want) || end != (End{}) {
				t.Fatalf("%q reads as %+v, %v; want a refusal that says %q", test.content, end, err, test.want)
			}
		})
	}
	if _, err := Parse([]byte(replace(runIDForTest, "")), ""); err == nil {
		t.Fatal("a record of no run was read for no run")
	}
}

func TestARecordThatParseWouldRefuseIsNotWritten(t *testing.T) {
	for name, test := range map[string]struct {
		runID string
		end   End
	}{
		"no run":               {"", End{allocationForTest, 0}},
		"no allocation":        {runIDForTest, End{"", 0}},
		"an exit code below 0": {runIDForTest, End{allocationForTest, -1}},
		"an exit code of 256":  {runIDForTest, End{allocationForTest, 256}},
	} {
		if content, err := Format(test.runID, test.end); err == nil {
			t.Errorf("%s: wrote %q", name, content)
		}
	}
}

func TestTheLargestRecordIsFarBelowTheLimit(t *testing.T) {
	content, err := Format(runIDForTest, End{AllocationID: allocationForTest, ExitCode: 255})
	if err != nil || len(content)*8 > MaximumBytes {
		t.Fatalf("a record takes %d bytes, %v; the limit is %d", len(content), err, MaximumBytes)
	}
}
