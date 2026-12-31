// Package modelaccess reads what a run may do with models: the door_settings of
// an allowance, as the owner writes them for a lane of MAGS
// (.docs/system_overview/egress_lanes.md, section 5). ES passes them on unread,
// so MAGS alone judges them.
package modelaccess

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"execution-substrate/es/contract"
	"execution-substrate/internal/exactkeys"
	"execution-substrate/addons/mags/money"
)

// Settings are the settings as the owner writes them.
type Settings struct {
	ModelAPIs      []ModelAPI `json:"model_apis"`
	MaxRunSpendUSD string     `json:"max_run_spend_usd"`
}

// ModelAPI is what a run may ask of one model API.
type ModelAPI struct {
	API     string   `json:"api"`
	KeyName string   `json:"key_name"`
	Models  []string `json:"models"`
}

// Access is what valid settings give one run.
type Access struct {
	ModelAPIs   []ModelAPI
	MaxRunSpend money.Amount
}

// Parse checks everything about settings that depends neither on the time nor
// on what MAGS holds.
func Parse(raw json.RawMessage) (Access, error) {
	var settings Settings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return Access{}, fmt.Errorf("door_settings is not of the expected form: %w", err)
	}
	// This also refuses a key that MAGS does not have.
	if err := exactkeys.CheckPart(raw, settings, "door_settings"); err != nil {
		return Access{}, err
	}
	if len(settings.ModelAPIs) == 0 {
		return Access{}, errors.New("model_apis is empty: a run without a model API needs no lane of MAGS")
	}
	seen := map[string]bool{}
	for _, access := range settings.ModelAPIs {
		if !contract.ValidName(access.API) {
			return Access{}, fmt.Errorf("api %q is not the name of a model API", access.API)
		}
		if seen[access.API] {
			return Access{}, fmt.Errorf("model API %q is listed twice", access.API)
		}
		seen[access.API] = true
		if !contract.ValidName(access.KeyName) {
			return Access{}, fmt.Errorf("key_name %q is not a key name", access.KeyName)
		}
		if len(access.Models) == 0 {
			return Access{}, fmt.Errorf("model API %q lists no model", access.API)
		}
		for i, model := range access.Models {
			if model == "" || slices.Contains(access.Models[:i], model) {
				return Access{}, fmt.Errorf("model API %q lists an empty or repeated model name", access.API)
			}
		}
	}
	most, err := money.ParseSpendCap(settings.MaxRunSpendUSD)
	if err != nil {
		return Access{}, err
	}
	return Access{ModelAPIs: settings.ModelAPIs, MaxRunSpend: most}, nil
}

// To returns what the run may ask of one model API.
func (a Access) To(api string) (ModelAPI, bool) {
	for _, access := range a.ModelAPIs {
		if access.API == api {
			return access, true
		}
	}
	return ModelAPI{}, false
}
