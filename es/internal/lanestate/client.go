// Package lanestate asks the host whether an egress lane is in place, before a
// run starts on it.
package lanestate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"execution-substrate/internal/exactkeys"
	"execution-substrate/internal/observability"
)

const (
	// SocketPath is where the host answers.
	SocketPath = "/run/execution-substrate-egress-lanes.sock"

	schemaName     = "execution-substrate.egress-lanes-state"
	schemaVersion  = "v1"
	maxAnswerBytes = 1 << 20
	answerTimeout  = 20 * time.Second
)

var networkName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

var specialNetworks = []string{"host", "none", "bridge", "default"}

type state struct {
	Schema *struct {
		Name    *string `json:"name"`
		Version *string `json:"version"`
	} `json:"schema"`
	Endpoints []struct {
		Address *string `json:"address"`
		Network *string `json:"network"`
		Ready   *bool   `json:"ready"`
		Problem *string `json:"problem"`
	} `json:"endpoints"`
	Problem *string `json:"problem"`
}

type Client struct {
	socket  string
	timeout time.Duration
}

func New() *Client { return &Client{socket: SocketPath, timeout: answerTimeout} }

// Network returns the network to which a run on a lane with this endpoint has to
// be attached. An error means that no run may start on such a lane now.
func (c *Client) Network(ctx context.Context, endpoint netip.AddrPort) (string, error) {
	network, err := c.network(ctx, endpoint)
	if err != nil {
		return "", fmt.Errorf("the egress lane to %s is not in place: %w", endpoint, observability.LogTextError(err))
	}
	return network, nil
}

func (c *Client) network(ctx context.Context, endpoint netip.AddrPort) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	connection, err := (&net.Dialer{Timeout: c.timeout}).DialContext(ctx, "unix", c.socket)
	if err != nil {
		return "", err
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	answer, err := io.ReadAll(io.LimitReader(connection, maxAnswerBytes+1))
	if ctx.Err() != nil {
		return "", fmt.Errorf("the host gave no whole answer in time: %w", context.Cause(ctx))
	}
	if err != nil {
		return "", err
	}
	if len(answer) > maxAnswerBytes {
		return "", errors.New("the answer of the host is larger than 1 MiB")
	}
	return networkOf(answer, endpoint)
}

func networkOf(answer []byte, endpoint netip.AddrPort) (string, error) {
	var found state
	decoder := json.NewDecoder(bytes.NewReader(answer))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&found); err != nil {
		return "", fmt.Errorf("the host's answer is not in the form that ES knows: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", errors.New("the host's answer has something after its object")
	}
	if err := exactkeys.Check(answer, found); err != nil {
		return "", fmt.Errorf("the host's answer is not in the form that ES knows: %w", err)
	}
	if found.Schema == nil || found.Schema.Name == nil || found.Schema.Version == nil || *found.Schema.Name != schemaName || *found.Schema.Version != schemaVersion {
		return "", errors.New("the host's answer has another schema")
	}
	if found.Problem == nil || found.Endpoints == nil {
		return "", errors.New("the host's answer lacks a field")
	}
	if *found.Problem != "" {
		return "", errors.New(*found.Problem)
	}
	network, seen := "", false
	for _, e := range found.Endpoints {
		if e.Address == nil || e.Network == nil || e.Ready == nil || e.Problem == nil || *e.Ready != (*e.Problem == "") {
			return "", errors.New("lacks")
		}
		if *e.Address != endpoint.String() {
			continue
		}
		if seen {
			return "", errors.New("twice")
		}
		seen = true
		if !*e.Ready {
			return "", errors.New(*e.Problem)
		}
		if !networkName.MatchString(*e.Network) || slices.Contains(specialNetworks, *e.Network) {
			return "", fmt.Errorf("the host names %q as the network of the lane", *e.Network)
		}
		network = *e.Network
	}
	if !seen {
		return "", errors.New("the host has no network for it; add the endpoint to the settings of the lanes and run scripts/egress_lanes.sh apply")
	}
	return network, nil
}
