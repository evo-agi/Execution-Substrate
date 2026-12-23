package api

// AllowanceResponse says that MAGS holds the allowance of a run.
type AllowanceResponse struct {
	RunID string `json:"run_id"`
}

type HealthResponse struct {
	Status               string                     `json:"status"`
	Ready                bool                       `json:"ready"`
	Service              string                     `json:"service"`
	AdditionalProperties HealthAdditionalProperties `json:"additional_properties"`
}

type HealthAdditionalProperties struct {
	Lanes []HealthLane `json:"lanes"`
}

// HealthLane is what health says about one lane.
type HealthLane struct {
	Name string `json:"name"`
	// RefusedRunTokens counts, since the start of MAGS, the requests that it
	// refused for their run token. No ledger has a line for them.
	RefusedRunTokens int64 `json:"refused_run_tokens"`
}

type ErrorResponse struct {
	Error string `json:"error"`
}
