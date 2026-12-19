package app

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// ParseTrustFloor reads the value of `es state`'s -trust-floor: a whole
// number from 0, which means none, to the highest sequence EGS can sign.
func ParseTrustFloor(text string) (int64, error) {
	if text == "" {
		return 0, errors.New("-trust-floor is required: give the highest EGS update_revision ever published for this host, from your record kept off it, or 0 on a new host")
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || value > egscontract.MaxTrustModelSequence || strconv.FormatInt(value, 10) != text {
		return 0, fmt.Errorf("-trust-floor %q is not a whole number from 0 to %d", text, int64(egscontract.MaxTrustModelSequence))
	}
	return value, nil
}

// InitState makes the installation database in cfg's state.dir, with the
// trust floor at trustFloor, and returns the line `es state init` prints.
func InitState(ctx context.Context, cfg config.Config, trustFloor int64) (string, error) {
	if cfg.State.Dir == "" {
		return "", errors.New("state.dir is not set in the config: set it to a folder that ES's user owns with mode 0700 (.docs/system_overview/configuration.md, \"state\")")
	}
	installation, floor, err := controlstate.Init(ctx, cfg.State.Dir, trustFloor)
	if err != nil {
		return "", fmt.Errorf("make the installation database in %s: %w", cfg.State.Dir, err)
	}
	return fmt.Sprintf("es state init: installation %x, epoch %d, trust floor sequence %d; ES accepts only EGS trust under a sequence above %d",
		installation.ID[:8], installation.Epoch, floor.Value, floor.Value), nil
}

// RestoreState applies the restore rule to the installation database in
// cfg's state.dir, with trustFloor as the value proven off the host, and
// returns the line `es state restore` prints.
func RestoreState(ctx context.Context, cfg config.Config, trustFloor int64) (string, error) {
	if cfg.State.Dir == "" {
		return "", errors.New("state.dir is not set in the config: set it to the folder of the restored installation database")
	}
	before, after, installation, err := controlstate.Restore(ctx, cfg.State.Dir, trustFloor)
	if err != nil {
		return "", fmt.Errorf("restore the installation database in %s: %w", cfg.State.Dir, err)
	}
	return fmt.Sprintf("es state restore: installation %x, epoch %d to %d, trust floor sequence %d (restored %d, given %d); "+
		"ES accepts only EGS trust under a sequence above %d: set EGS's update_revision above it and restart EGS before you start ES",
		installation.ID[:8], before.Epoch, installation.Epoch, after.Value, before.Value, trustFloor, after.Value), nil
}
