package contract

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/testutil"
)

const page = ".docs/system_overview/egress_lanes.md"

func TestTheAllowanceOnTheContractPage(t *testing.T) {
	t.Parallel()

	section := testutil.Section(t, testutil.Read(t, page), "## 7. The allowance", "## 8.")
	fields := reflect.TypeOf(Allowance{})
	for i := range fields.NumField() {
		testutil.ContainsAll(t, page, section, "\n| `"+fields.Field(i).Tag.Get("json")+"` | ")
	}
	if got := strings.Count(section, "\n| `"); got != fields.NumField() {
		t.Errorf("the page has %d fields, and the code %d", got, fields.NumField())
	}
	testutil.ContainsAll(t, page, testutil.Compact(section),
		"| `schema` | The name `"+AllowanceSchema.Name+"` and the version `"+AllowanceSchema.Version+"` |",
		"with the run ID as `id`, and as `token_digest` `sha256:` and the SHA-256 of the whole run token",
		"at most `1000000.00` |",
		"one that would end more than 7 days after it arrives.",
		"`413` to one of more than 16 KiB",
		"The run token is the run ID, a dot, and 256 random bits.",
	)
	if MaxRunSpend != 1_000_000*dollar || MaxAllowanceTime != 7*24*time.Hour || MaxAllowanceBytes != 16<<10 || runTokenRandomBytes*8 != 256 {
		t.Errorf("the code has %s, %v, %d bytes and %d random bytes", MaxRunSpend, MaxAllowanceTime, MaxAllowanceBytes, runTokenRandomBytes)
	}
	testutil.ContainsAll(t, page, testutil.Compact(testutil.Read(t, page)), "MAGS takes 4,096 tokens.")
	if UnpublishedPromptTokens != 4_096 {
		t.Errorf("the code takes %d tokens", UnpublishedPromptTokens)
	}
}
