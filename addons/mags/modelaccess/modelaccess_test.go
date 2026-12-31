package modelaccess

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
	"execution-substrate/addons/mags/money"
)

const written = `{"model_apis":[{"api":"some-api","key_name":"dev","models":["model-1","model-2"]},{"api":"other-api","key_name":"dev","models":["model-1"]}],"max_run_spend_usd":"5.00"}`

func TestSettingsInAnyOrder(t *testing.T) {
	t.Parallel()

	want := Access{MaxRunSpend: 5_000_000_000, ModelAPIs: []ModelAPI{
		{API: "some-api", KeyName: "dev", Models: []string{"model-1", "model-2"}},
		{API: "other-api", KeyName: "dev", Models: []string{"model-1"}},
	}}
	for _, text := range []string{
		written,
		`{"max_run_spend_usd":"5.00","model_apis":[{"models":["model-1","model-2"],"key_name":"dev","api":"some-api"},{"api":"other-api","key_name":"dev","models":["model-1"]}]}`,
	} {
		got, err := Parse([]byte(text))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("Parse(%s) = %+v, %v", text, got, err)
		}
	}
	if api, ok := want.To("other-api"); !ok || api.Models[0] != "model-1" || len(api.Models) != 1 {
		t.Errorf("To = %+v, %v", api, ok)
	}
	if api, ok := want.To("third-api"); ok || api.KeyName != "" {
		t.Errorf("To an API that is not there = %+v, %v", api, ok)
	}
}

func TestSettingsThatMAGSCannotServe(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ old, new, want string }{
		"another form":           {`"5.00"`, `5`, "door_settings is not of the expected form: "},
		"an unknown key":         {`"key_name":"dev"`, `"key_name":"dev","region":"x"`, `door_settings.model_apis[0]: unknown key "region"`},
		"another letter case":    {`"max_run_spend_usd"`, `"Max_run_spend_usd"`, `door_settings: the key "Max_run_spend_usd" must be spelled`},
		"a cap twice":            {`"max_run_spend_usd":"5.00"`, `"max_run_spend_usd":"5.00","max_run_spend_usd":"50.00"`, `door_settings: the key "max_run_spend_usd" appears more than once`},
		"no cap":                 {`,"max_run_spend_usd":"5.00"`, ``, `max_run_spend_usd "" is not an amount`},
		"no model API":           {written[:strings.Index(written, `,"max`)], `{"model_apis":[]`, "model_apis is empty"},
		"the name of an API":     {`"some-api"`, `"Some API"`, `api "Some API" is not the name of a model API`},
		"an API twice":           {`"other-api"`, `"some-api"`, `model API "some-api" is listed twice`},
		"the name of a key":      {`"dev"`, `"../dev"`, `key_name "../dev" is not a key name`},
		"no model":               {`["model-1","model-2"]`, `[]`, `model API "some-api" lists no model`},
		"a model without a name": {`"model-2"`, `""`, `model API "some-api" lists an empty or repeated model name`},
		"a model twice":          {`"model-2"`, `"model-1"`, `model API "some-api" lists an empty or repeated model name`},
	} {
		if !strings.Contains(written, test.old) {
			t.Fatalf("%s: the settings have no %s", name, test.old)
		}
		got, err := Parse([]byte(strings.Replace(written, test.old, test.new, 1)))
		if err == nil || !strings.HasPrefix(err.Error(), test.want) || got.ModelAPIs != nil || got.MaxRunSpend != money.Amount(0) {
			t.Errorf("%s: %+v, %v, want %s", name, got, err, test.want)
		}
	}
}

// The owner copies the lane on the contract page.
func TestTheLaneOnTheContractPage(t *testing.T) {
	t.Parallel()

	const page = ".docs/system_overview/egress_lanes.md"
	content := testutil.Read(t, page)
	_, after, _ := strings.Cut(content, "```json\n")
	example, _, _ := strings.Cut(after, "```")
	var lane struct {
		DoorSettings json.RawMessage `json:"door_settings"`
	}
	if err := json.Unmarshal([]byte(example), &lane); err != nil {
		t.Fatalf("%s: %v", page, err)
	}
	got, err := Parse(lane.DoorSettings)
	want := Access{MaxRunSpend: 5_000_000_000, ModelAPIs: []ModelAPI{{API: "anthropic-messages", KeyName: "agent-runs", Models: []string{"claude-sonnet-5-5"}}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%s: %+v, %v", page, got, err)
	}
	testutil.ContainsAll(t, page, testutil.Compact(content), "more than zero and at most `1000000.00`")
	for amount, fits := range map[string]bool{"0.00": false, "0.01": true, "1000000.00": true, "1000000.01": false} {
		if _, err := money.ParseSpendCap(amount); (err == nil) != fits {
			t.Errorf("a cap of %s: %v", amount, err)
		}
	}
}
