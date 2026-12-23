package contract

import (
	"path/filepath"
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
		"one that would end more than 7 days after it arrives.",
		"`413` to one of more than 16 KiB",
		"The run token is the run ID, a dot, and 256 random bits.",
	)
	if MaxAllowanceTime != 7*24*time.Hour || MaxAllowanceBytes != 16<<10 || runTokenRandomBytes*8 != 256 {
		t.Errorf("the code has %v, %d bytes and %d random bytes", MaxAllowanceTime, MaxAllowanceBytes, runTokenRandomBytes)
	}
}

// ES serves runs of any kind. What a door does belongs to that door, so a word
// of one here would make ES depend on it.
func TestTheContractKnowsNoKindOfDoor(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(testutil.Path("es/contract/*.go"))
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		read++
		content := strings.ToLower(testutil.Read(t, file))
		for _, word := range []string{"mags", "model", "vendor", "price", "spend", "dollar", "usd"} {
			if strings.Contains(content, word) {
				t.Errorf("%s has the word %q: what a door does goes to the service behind it", file, word)
			}
		}
	}
	if read != 2 {
		t.Errorf("read %d files of es/contract", read)
	}
}
