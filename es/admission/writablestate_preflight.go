package admission

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"execution-substrate/es/internal/ownershipnorm"
	"golang.org/x/sys/unix"
)

const (
	ownershipNormalizationMarkerName          = ownershipnorm.MarkerFileName
	ownershipNormalizationMarkerSchemaVersion = ownershipnorm.SchemaVersion
	ownershipNormalizationMarkerStatus        = ownershipnorm.MarkerStatus
	maxOwnershipNormalizationMarkerBytes      = 256 << 10
)

var ownershipNormalizationRequiredPaths = ownershipnorm.RequiredPaths()

type ownershipNormalizationMarker = ownershipnorm.Marker

type ownershipNormalizationMarkerExpectations = ownershipnorm.ValidationOptions

func loadValidatedOwnershipNormalizationMarkerAt(directoryFD int, expectations ownershipNormalizationMarkerExpectations) (*ownershipNormalizationMarker, []byte, error) {
	payloadBytes, err := readPlatformStateFileAt(directoryFD, "ownership-normalization", "marker", ownershipNormalizationMarkerName, maxOwnershipNormalizationMarkerBytes, expectations.ExpectedUID, expectations.ExpectedGID)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			if _, validateErr := ownershipnorm.ValidateState(nil, expectations); validateErr != nil {
				return nil, nil, validateErr
			}
			return nil, nil, nil
		}
		return nil, nil, err
	}

	var marker ownershipNormalizationMarker
	if err := json.Unmarshal(payloadBytes, &marker); err != nil {
		return nil, nil, fmt.Errorf("ownership-normalization marker is not valid JSON: %w", err)
	}
	if err := validateOwnershipNormalizationMarker(marker, expectations); err != nil {
		return nil, nil, err
	}
	return &marker, payloadBytes, nil
}

// readPlatformStateFileAt reads a file that the supervisor leaves for ES in a
// folder that only the platform state owner can write. The workload can write
// neither. A file that is not there is unix.ENOENT. subject and kind name the
// file in errors.
func readPlatformStateFileAt(directoryFD int, subject string, kind string, name string, limit int64, expectedUID *int, expectedGID *int) ([]byte, error) {
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
		return nil, fmt.Errorf("%s authority directory is not readable: %w", subject, err)
	}
	directoryIdentity := custodyIdentityFromStat(directoryStat)
	if !custodyIdentityIsDirectory(directoryIdentity) || os.FileMode(directoryStat.Mode).Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s authority directory is not a private directory", subject)
	}
	if expectedUID != nil && expectedGID != nil && (directoryIdentity.UID != *expectedUID || directoryIdentity.GID != *expectedGID) {
		return nil, fmt.Errorf("%s authority directory has unexpected ownership", subject)
	}

	content, identity, err := readStableRegularFileAt(directoryFD, name, limit, directoryIdentity.Device)
	if errors.Is(err, unix.ENOENT) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%s %s is not readable: %w", subject, kind, err)
	}
	if os.FileMode(identity.Mode).Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s %s is group- or world-writable", subject, kind)
	}
	if expectedUID != nil && expectedGID != nil && (identity.UID != *expectedUID || identity.GID != *expectedGID) {
		return nil, fmt.Errorf("%s %s has unexpected ownership", subject, kind)
	}
	return content, nil
}

func preflightOptionalOwnershipNormalizationMarker(platformDir string, expectations ownershipNormalizationMarkerExpectations) (bool, error) {
	marker, _, _, err := loadValidatedOwnershipNormalizationMarker(ownershipnorm.MarkerPath(platformDir), platformDir, expectations)
	return marker != nil, err
}

func loadValidatedOwnershipNormalizationMarker(markerPath string, authorityDir string, expectations ownershipNormalizationMarkerExpectations) (*ownershipNormalizationMarker, []byte, string, error) {
	cleanMarkerPath := filepath.Clean(markerPath)
	markerParent := filepath.Dir(cleanMarkerPath)
	if authorityDir != "" && filepath.Clean(authorityDir) != markerParent {
		return nil, nil, markerPath, fmt.Errorf("ownership-normalization marker authority path does not match its parent")
	}
	directory, err := openQualifiedDirectory(markerParent, false, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			if _, validateErr := ownershipnorm.ValidateState(nil, expectations); validateErr != nil {
				return nil, nil, markerPath, validateErr
			}
			return nil, nil, markerPath, nil
		}
		return nil, nil, markerPath, fmt.Errorf("ownership-normalization authority directory is not readable: %w", err)
	}
	defer directory.close()
	if err := directory.verifyVisible(); err != nil {
		return nil, nil, markerPath, fmt.Errorf("ownership-normalization authority directory is not stable: %w", err)
	}
	marker, payloadBytes, err := loadValidatedOwnershipNormalizationMarkerAt(directory.fd, expectations)
	if err != nil {
		return nil, nil, markerPath, err
	}
	return marker, payloadBytes, markerPath, nil
}

func validateOwnershipNormalizationMarker(marker ownershipNormalizationMarker, expectations ownershipNormalizationMarkerExpectations) error {
	return ownershipnorm.Validate(marker, expectations)
}
