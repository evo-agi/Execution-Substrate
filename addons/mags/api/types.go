package api

// HealthResponse has the form that every service here answers with, so the
// platform reads the health of an add-on like that of its own services.
type HealthResponse struct {
	Status               string                     `json:"status"`
	Ready                bool                       `json:"ready"`
	Service              string                     `json:"service"`
	AdditionalProperties HealthAdditionalProperties `json:"additional_properties"`
}

type HealthAdditionalProperties struct {
	Readiness HealthReadiness `json:"readiness"`
	Scopes    []HealthScope   `json:"scopes"`
}

type HealthReadiness struct {
	ServerStarted bool `json:"server_started"`
	// VendorKeys is "ready" while MAGS has the key of every scope, and
	// "unavailable" otherwise.
	VendorKeys string `json:"vendor_keys"`
	// SpendRecords is "ready" while the longest ledger of one more run would fit
	// under the owner's limit and on the disk, and "unavailable" otherwise.
	SpendRecords string `json:"spend_records"`
	// ModelPrices is "ready" while every scope has a model with a current
	// price, and "unavailable" otherwise.
	ModelPrices string `json:"model_prices"`
}

// HealthScope is what health says about one scope.
type HealthScope struct {
	Name string `json:"name"`
	// RefusedRunIdentities counts, since the start of MAGS, the requests that
	// it refused because it did not know that their run is active. No ledger
	// has a line for them.
	RefusedRunIdentities int64 `json:"refused_run_identities"`
}
