package config

// STAND-IN for the patch of issue 736. It has that issue's names and only the
// checks that the code around it needs. Replace it with the patch.

import (
	"fmt"
	"net/netip"
	"strings"
)

// EgressLaneConfig is one lane as the owner writes it.
type EgressLaneConfig struct {
	Name      string               `json:"name"`
	Endpoints []LaneEndpointConfig `json:"endpoints"`
	Env       []LaneVariableConfig `json:"env"`
	// ReachesWorkloadVault is the one field of the lane unrestricted, which ES
	// had before. ES knows it only to say what to do with such a lane.
	ReachesWorkloadVault *bool `json:"reaches_workload_vault,omitempty"`
}

type LaneEndpointConfig struct {
	Type    *string `json:"type"`
	Address *string `json:"address"`
	Name    *string `json:"name"`
	Scope   *string `json:"scope"`
}

type LaneVariableConfig struct {
	Type  *string `json:"type"`
	Name  *string `json:"name"`
	Value *string `json:"value"`
}

// EgressLane is a lane whose settings have been checked.
type EgressLane struct {
	Name      string
	Endpoint  LaneEndpoint
	Variables []LaneVariable
}

// LaneEndpoint is an AddonEndpoint or a ServiceEndpoint.
type LaneEndpoint interface{ laneEndpoint() }

type AddonEndpoint struct {
	Address netip.AddrPort
	Name    string
	Scope   string
}

type ServiceEndpoint struct{ Address netip.AddrPort }

func (AddonEndpoint) laneEndpoint()   {}
func (ServiceEndpoint) laneEndpoint() {}

// LaneVariable is a StaticVariable or a RunIdentityVariable.
type LaneVariable interface{ laneVariable() }

type StaticVariable struct{ Name, Value string }

type RunIdentityVariable struct{ Name string }

func (StaticVariable) laneVariable()      {}
func (RunIdentityVariable) laneVariable() {}

// ReadEgressLanes checks the lanes and returns them by name.
func ReadEgressLanes(field string, lanes []EgressLaneConfig, addons []AddonConfig) (map[string]EgressLane, error) {
	read := map[string]EgressLane{}
	for i, lane := range lanes {
		at := fmt.Sprintf("%s[%d]", field, i)
		if err := validateWorkloadGrantName(at+".name", lane.Name); err != nil {
			return nil, err
		}
		if _, ok := read[lane.Name]; ok {
			return nil, fmt.Errorf("%s.name must be unique", at)
		}
		if lane.ReachesWorkloadVault != nil {
			return nil, fmt.Errorf("%s.reaches_workload_vault is no setting any more: give the lane the one address that its runs may reach, in endpoints, or remove the lane and each egress_lane that names it", at)
		}
		if len(lane.Endpoints) != 1 {
			return nil, fmt.Errorf("%s.endpoints must have exactly one entry: give the lane the one address that its runs may reach", at)
		}
		endpoint, err := readLaneEndpoint(at+".endpoints[0]", lane.Endpoints[0], addons)
		if err != nil {
			return nil, err
		}
		checked := EgressLane{Name: lane.Name, Endpoint: endpoint}
		for j, variable := range lane.Env {
			one, err := readLaneVariable(fmt.Sprintf("%s.env[%d]", at, j), variable, endpoint)
			if err != nil {
				return nil, err
			}
			checked.Variables = append(checked.Variables, one)
		}
		read[lane.Name] = checked
	}
	return read, nil
}

func readLaneEndpoint(field string, endpoint LaneEndpointConfig, addons []AddonConfig) (LaneEndpoint, error) {
	if endpoint.Type == nil || endpoint.Address == nil {
		return nil, fmt.Errorf("%s needs type and address", field)
	}
	address, err := netip.ParseAddrPort(*endpoint.Address)
	if err != nil || !address.Addr().Is4() || !address.Addr().IsPrivate() || address.Port() == 0 || address.String() != *endpoint.Address {
		return nil, fmt.Errorf("%s.address must be one private IPv4 address and port", field)
	}
	switch *endpoint.Type {
	case "service":
		if endpoint.Name != nil || endpoint.Scope != nil {
			return nil, fmt.Errorf("%s has type service, which has no name and no scope", field)
		}
		return ServiceEndpoint{Address: address}, nil
	case "addon":
		if endpoint.Name == nil || endpoint.Scope == nil {
			return nil, fmt.Errorf("%s has type addon, which needs name and scope", field)
		}
		for _, addon := range addons {
			if addon.Name == *endpoint.Name {
				return AddonEndpoint{Address: address, Name: addon.Name, Scope: *endpoint.Scope}, nil
			}
		}
		return nil, fmt.Errorf("%s.name must be the name of an entry in addons", field)
	}
	return nil, fmt.Errorf("%s.type must be addon or service", field)
}

func readLaneVariable(field string, variable LaneVariableConfig, endpoint LaneEndpoint) (LaneVariable, error) {
	if variable.Type == nil || variable.Name == nil || variable.Value == nil {
		return nil, fmt.Errorf("%s needs type, name and value", field)
	}
	if VariableIsSetByTheRuntime(*variable.Name) {
		return nil, fmt.Errorf("%s.name is a variable that ES or the runtime sets", field)
	}
	switch *variable.Type {
	case "static":
		if strings.Contains(*variable.Value, "${") {
			return nil, fmt.Errorf("%s.value must not contain ${", field)
		}
		return StaticVariable{Name: *variable.Name, Value: *variable.Value}, nil
	case "reference":
		if _, ok := endpoint.(AddonEndpoint); !ok || *variable.Value != "run_identity" {
			return nil, fmt.Errorf("%s.value must be run_identity, on a lane with an addon", field)
		}
		return RunIdentityVariable{Name: *variable.Name}, nil
	}
	return nil, fmt.Errorf("%s.type must be static or reference", field)
}

// CheckLaneForProfile refuses a lane that a run on runtimeProfile may not have.
func CheckLaneForProfile(field string, runtimeProfile string, lane EgressLane) error {
	if runtimeProfile != WorkloadGrantRuntimeProfileAgent {
		return fmt.Errorf("%s: only runtime_profile %q may have this lane", field, WorkloadGrantRuntimeProfileAgent)
	}
	return nil
}

// VariableIsSetByTheRuntime says whether ES or the runtime sets the
// environment variable name in a run itself.
func VariableIsSetByTheRuntime(name string) bool {
	switch name {
	case "HOME", "HOSTNAME", "SERVICE_ID", "SSL_CERT_FILE", "TMPDIR":
		return true
	}
	return strings.HasPrefix(name, "EXEC_") || strings.HasPrefix(name, "NOMAD_") || strings.HasPrefix(name, "VAULT_")
}
