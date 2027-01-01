package admission

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/netip"

	esconfig "execution-substrate/es/config"
)

// A run that its grant puts on an egress lane reaches the one address of that
// lane and nothing else (.docs/system_overview/egress_lanes.md). This file
// reads the lane of a run from ES's settings, and asks before each start whether
// the lane is in place and its add-on ready.

const codeEgressLaneUnavailable, codeAddonUnavailable = "egress_lane_unavailable", "addon_unavailable"

// resolvedLane is the lane of a run. Every field is empty for a run without one.
type resolvedLane struct {
	privateExecutionValue
	name     string
	endpoint netip.AddrPort
	// addon and scope are empty when the endpoint is no add-on.
	addon, scope string
	variables    []esconfig.LaneVariable
}

func (l resolvedLane) selected() bool { return l.name != "" }

func copyResolvedLane(lane resolvedLane) resolvedLane {
	lane.variables = append([]esconfig.LaneVariable(nil), lane.variables...)
	return lane
}

// resolveLane returns the lane that the grant names, and refuses a request that
// sets one of the lane's variables itself. Without a name there is no lane.
func (s *Service) resolveLane(name string, environment map[string]string) (resolvedLane, *Error) {
	if name == "" {
		return resolvedLane{}, nil
	}
	configured, ok := s.egressLanes[name]
	if !ok {
		return resolvedLane{}, networkAccessNotGrantedError()
	}
	lane := resolvedLane{name: configured.Name, variables: configured.Variables}
	switch endpoint := configured.Endpoint.(type) {
	case esconfig.AddonEndpoint:
		lane.endpoint, lane.addon, lane.scope = endpoint.Address, endpoint.Name, endpoint.Scope
	case esconfig.ServiceEndpoint:
		lane.endpoint = endpoint.Address
	default:
		return resolvedLane{}, networkAccessNotGrantedError()
	}
	for _, variable := range lane.variables {
		key := laneVariableName(variable)
		if _, set := environment[key]; set {
			return resolvedLane{}, quotingRequestError(codeInvalidRequest, "environment key is set by the egress lane of this run: leave it out", ": "+key, "")
		}
	}
	return copyResolvedLane(lane), nil
}

func laneVariableName(variable esconfig.LaneVariable) string {
	switch variable := variable.(type) {
	case esconfig.StaticVariable:
		return variable.Name
	case esconfig.RunIdentityVariable:
		return variable.Name
	}
	return ""
}

// readyLane asks whether a run may start on lane now, and returns the network to
// which the run has to be attached. It asks anew for each run: first the host,
// whether the lane is in place, and then the add-on, whether it could serve one
// more run. The caller learns which of the two was not ready, and ES's log why.
func (s *Service) readyLane(ctx context.Context, lane resolvedLane) (string, *Error) {
	if !lane.selected() {
		return "", nil
	}
	network, err := s.laneState.Network(ctx, lane.endpoint)
	if err != nil {
		log.Printf("es admission: egress lane %s: %v", lane.name, err)
		return "", &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeEgressLaneUnavailable,
			Message: "egress lane " + lane.name + " is not in place",
		}
	}
	if lane.addon == "" {
		return network, nil
	}
	if err := s.addonReady(ctx, lane.addon); err != nil {
		log.Printf("es admission: egress lane %s: %v", lane.name, err)
		return "", &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeAddonUnavailable,
			Message: "add-on " + lane.addon + " is not ready",
		}
	}
	return network, nil
}

// laneState is what lanestate.Client does.
type laneState interface {
	Network(ctx context.Context, endpoint netip.AddrPort) (string, error)
}

func (s *Service) addonReady(ctx context.Context, name string) error {
	client, ok := s.addonClients[name]
	if !ok {
		return errors.New("ES has no add-on with the name " + name)
	}
	return client.CheckReady(ctx)
}
