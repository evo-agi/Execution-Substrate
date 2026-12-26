package runtimehelper

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseSupervisorArgsRequiresFieldsAndPreservesWorkloadArgv(t *testing.T) {
	_, err := parseSupervisorArgs(nil)
	if err == nil || !strings.Contains(err.Error(), "--payload-archive is required") {
		t.Fatalf("expected missing payload-archive validation, got %v", err)
	}

	cfg, err := parseSupervisorArgs([]string{
		"--payload-archive", "/tmp/payload.tgz",
		"--work-dir", "/execution/run/work",
		"--result-dir", "/execution/run/result",
		"--entrypoint", "/execution/run/work/entrypoint",
		"--timeout-seconds", "17",
		"--",
		"--flag",
		"arg",
	})
	if err != nil {
		t.Fatalf("parse supervisor args: %v", err)
	}
	if cfg.payloadArchive != "/tmp/payload.tgz" || cfg.workDir != "/execution/run/work" || cfg.resultDir != "/execution/run/result" || cfg.entrypoint != "/execution/run/work/entrypoint" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if cfg.timeoutSeconds != 17 {
		t.Fatalf("expected parsed timeout, got %d", cfg.timeoutSeconds)
	}
	if len(cfg.workloadArgv) != 2 || cfg.workloadArgv[0] != "--flag" || cfg.workloadArgv[1] != "arg" {
		t.Fatalf("expected workload argv to be preserved, got %#v", cfg.workloadArgv)
	}
}

func TestParseSupervisorArgsRefusesATimeLimitOutOfRange(t *testing.T) {
	for value, accepted := range map[string]bool{
		"-1": false, "0": true, "2147483647": true, "2147483648": false, "9223372037": false, "18446744075": false,
	} {
		cfg, err := parseSupervisorArgs([]string{
			"--payload-archive", "/tmp/payload.tgz",
			"--work-dir", "/execution/run/work",
			"--result-dir", "/execution/run/result",
			"--entrypoint", "/execution/run/work/entrypoint",
			"--timeout-seconds", value,
		})
		if accepted {
			if err != nil || fmt.Sprint(cfg.timeoutSeconds) != value {
				t.Errorf("--timeout-seconds %s: got %d, %v", value, cfg.timeoutSeconds, err)
			}
			continue
		}
		if err == nil || err.Error() != "--timeout-seconds must be from 0 to 2147483647" {
			t.Errorf("--timeout-seconds %s: error = %v", value, err)
		}
	}
}

func TestParseSupervisorArgsReadsTheTimeToFinish(t *testing.T) {
	parse := func(options ...string) (supervisorConfig, error) {
		return parseSupervisorArgs(append([]string{
			"--payload-archive", "/a.tar.gz", "--work-dir", "/run/work", "--result-dir", "/run/result", "--entrypoint", "/run/work/entrypoint",
		}, options...))
	}
	for _, test := range []struct {
		options      []string
		time         time.Duration
		whenStopped  time.Duration
		wantsRefusal bool
	}{
		// Nomad's own default leaves a stopped supervisor 5 seconds.
		{nil, 5 * time.Second, 2 * time.Second, false},
		{[]string{"--time-to-finish-seconds", "0"}, 5 * time.Second, 2 * time.Second, false},
		{[]string{"--time-to-finish-seconds", "1"}, time.Second, time.Second, false},
		{[]string{"--time-to-finish-seconds", "20"}, 20 * time.Second, 20 * time.Second, false},
		{[]string{"--time-to-finish-seconds", "600"}, 600 * time.Second, 600 * time.Second, false},
		{[]string{"--time-to-finish-seconds", "601"}, 0, 0, true},
		{[]string{"--time-to-finish-seconds", "-1"}, 0, 0, true},
	} {
		cfg, err := parse(test.options...)
		if test.wantsRefusal {
			if err == nil || err.Error() != "--time-to-finish-seconds must be from 0 to 600" {
				t.Errorf("%q: %v, want a refusal", test.options, err)
			}
			continue
		}
		if err != nil || cfg.timeToFinish != test.time || cfg.timeToFinishWhenStopped != test.whenStopped {
			t.Errorf("%q: %s, when stopped %s, %v; want %s and %s", test.options, cfg.timeToFinish, cfg.timeToFinishWhenStopped, err, test.time, test.whenStopped)
		}
	}
}

func TestParseSupervisorArgsRejectsBlankRequiredFlagsUnknownFlagsAndDefaults(t *testing.T) {
	for _, flagName := range []string{"--payload-archive", "--work-dir", "--result-dir", "--entrypoint"} {
		args := []string{"--payload-archive", "/payload.tgz", "--work-dir", "/work", "--result-dir", "/result", "--entrypoint", "/work/entrypoint"}
		for i, arg := range args {
			if arg == flagName {
				args[i+1] = "  "
			}
		}
		_, err := parseSupervisorArgs(args)
		requireErrorContaining(t, err, flagName+" is required")
	}
	if _, err := parseSupervisorArgs([]string{"--payload-archive", "/payload.tgz", "--work-dir", "/work", "--result-dir", "/result", "--entrypoint", "/work/entrypoint", "--unknown"}); err == nil {
		t.Fatal("expected unknown flag error")
	}
	cfg, err := parseSupervisorArgs([]string{"--payload-archive", "/payload.tgz", "--work-dir", "/work", "--result-dir", "/result", "--entrypoint", "/work/entrypoint"})
	if err != nil || cfg.timeoutSeconds != 0 || len(cfg.workloadArgv) != 0 {
		t.Fatalf("expected zero timeout default and no workload argv, got %+v err %v", cfg, err)
	}
}

func TestArchiveDestinationPathRejectsAbsoluteAndEscapingPaths(t *testing.T) {
	root := t.TempDir()

	validPath, err := archiveDestinationPath(root, "bin/entrypoint")
	if err != nil {
		t.Fatalf("expected relative workload path to succeed, got %v", err)
	}
	if validPath != filepath.Join(root, "bin", "entrypoint") {
		t.Fatalf("unexpected resolved workload path %q", validPath)
	}
	spacePath, err := archiveDestinationPath(root, "./ entrypoint")
	if err != nil || spacePath != filepath.Join(root, " entrypoint") {
		t.Fatalf("raw name did not keep whitespace exposed by cleaning: %q %v", spacePath, err)
	}
	canonicalPath, err := canonicalArchiveDestinationPath(root, " entrypoint")
	if err != nil || canonicalPath != filepath.Join(root, " entrypoint") {
		t.Fatalf("canonical name was re-trimmed: %q %v", canonicalPath, err)
	}

	_, err = archiveDestinationPath(root, "/etc/passwd")
	if err == nil || !strings.Contains(err.Error(), "outside the work tree") {
		t.Fatalf("expected absolute path rejection, got %v", err)
	}

	_, err = archiveDestinationPath(root, "../escape")
	if err == nil || !strings.Contains(err.Error(), "outside the work tree") {
		t.Fatalf("expected escape rejection, got %v", err)
	}
	_, err = canonicalArchiveDestinationPath(root, "../escape")
	if err == nil {
		t.Fatal("canonical destination containment accepted traversal")
	}
	for _, name := range []string{"", ".", "..", "nested/../../escape"} {
		if _, err := canonicalArchiveDestinationPath(root, name); err == nil {
			t.Fatalf("canonical destination accepted escaping name %q", name)
		}
	}
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{"cleans harmless traversal", "bin/../entrypoint", filepath.Join(root, "entrypoint")},
		{"cleans duplicate separators", "support//data.txt", filepath.Join(root, "support", "data.txt")},
	} {
		got, err := archiveDestinationPath(root, tc.input)
		if err != nil || got != tc.want {
			t.Fatalf("%s: expected %q, got %q err %v", tc.name, tc.want, got, err)
		}
	}
	for _, input := range []string{"nested/../../escape", " ../escape"} {
		_, err := archiveDestinationPath(root, input)
		requireRefusal(t, err, "outside the work tree")
	}
}

func TestExtractWorkloadArchiveExtractsFilesAndRejectsUnsupportedEntries(t *testing.T) {
	oldUmask := syscall.Umask(0)
	defer syscall.Umask(oldUmask)

	successArchive := writeSupervisorArchive(t,
		supervisorArchiveEntry{name: "bin", typeflag: tar.TypeDir, mode: 0o755},
		supervisorArchiveEntry{name: "bin/entrypoint", typeflag: tar.TypeReg, mode: 0o755, body: []byte("#!/bin/sh\necho ok\n")},
		supervisorArchiveEntry{name: "support/data.txt", typeflag: tar.TypeReg, mode: 0o600, body: []byte("data\n")},
	)
	destination := t.TempDir()
	if err := extractWorkloadArchive(successArchive, destination); err != nil {
		t.Fatalf("extract workload archive: %v", err)
	}
	entrypointPath := filepath.Join(destination, "bin", "entrypoint")
	content, err := os.ReadFile(entrypointPath)
	if err != nil {
		t.Fatalf("read extracted entrypoint: %v", err)
	}
	if string(content) != "#!/bin/sh\necho ok\n" {
		t.Fatalf("unexpected extracted content %q", string(content))
	}
	requireMode(t, entrypointPath, 0o755)
	requireMode(t, filepath.Join(destination, "bin"), 0o755)
	requireMode(t, filepath.Join(destination, "support"), 0o755)

	unsupportedArchive := writeSupervisorArchive(t,
		supervisorArchiveEntry{name: "bin/link", typeflag: tar.TypeSymlink, linkname: "entrypoint", mode: 0o777},
	)
	err = extractWorkloadArchive(unsupportedArchive, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("expected unsupported entry type error, got %v", err)
	}
}

func TestExtractWorkloadArchiveRefusesToOverwriteExistingFile(t *testing.T) {
	archive := writeSupervisorArchive(t,
		supervisorArchiveEntry{name: "entrypoint", typeflag: tar.TypeReg, mode: 0o600, body: []byte("archive")},
	)
	destination := t.TempDir()
	target := filepath.Join(destination, "entrypoint")
	if err := os.WriteFile(target, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := extractWorkloadArchive(archive, destination)
	requireRefusal(t, err, "file exists")
	content, readErr := os.ReadFile(target)
	if readErr != nil || string(content) != "existing" {
		t.Fatalf("existing destination file changed: content=%q err=%v", content, readErr)
	}
}

func TestExtractWorkloadArchiveRejectsMalformedTarHeader(t *testing.T) {
	payload := make([]byte, 512)
	copy(payload, "not-a-tar-header")
	var compressed bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressed)
	if _, err := gzipWriter.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "payload.tar.gz")
	if err := os.WriteFile(archivePath, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	err := extractWorkloadArchive(archivePath, t.TempDir())
	requireRefusal(t, err, "read workload archive")
}

func TestWorkloadExitErrorMapsExitCodeAndSignal(t *testing.T) {
	exitCmd := exec.Command("/bin/sh", "-c", "exit 7")
	exitErr := runCommandForExitError(t, exitCmd)
	mapped := workloadExitError(exitErr)

	var codeErr *exitError
	if !errors.As(mapped, &codeErr) {
		t.Fatalf("expected exitError, got %T %v", mapped, mapped)
	}
	if codeErr.code != 7 || !strings.Contains(codeErr.Error(), "code 7") {
		t.Fatalf("expected exit code 7 mapping, got %+v", codeErr)
	}

	signalCmd := exec.Command("/bin/sh", "-c", "kill -TERM $$")
	signalErr := runCommandForExitError(t, signalCmd)
	mapped = workloadExitError(signalErr)
	if !errors.As(mapped, &codeErr) {
		t.Fatalf("expected signal mapping to exitError, got %T %v", mapped, mapped)
	}
	if codeErr.code != 128+int(syscall.SIGTERM) || !strings.Contains(codeErr.Error(), "terminated by signal") {
		t.Fatalf("expected SIGTERM mapping, got %+v", codeErr)
	}
	if mapped := workloadExitError(nil); mapped != nil {
		t.Fatalf("expected nil exit error for nil error, got %v", mapped)
	}
	mapped = workloadExitError(errors.New("spawn failed"))
	if !errors.As(mapped, &codeErr) || codeErr.code != 1 || !strings.Contains(mapped.Error(), "spawn failed") {
		t.Fatalf("expected generic workload error to map to exit 1 with cause, got %T %v", mapped, mapped)
	}
}

func TestCombineWorkloadAndNormalizationErrorPreservesBothOutcomes(t *testing.T) {
	if err := combineWorkloadAndNormalizationError(nil, nil); err != nil {
		t.Fatalf("expected nil combined error, got %v", err)
	}
	workloadFailure := newExitError(9, errors.New("workload failed"))
	if got := combineWorkloadAndNormalizationError(workloadFailure, nil); got != workloadFailure {
		t.Fatalf("expected workload outcome to pass through, got %v", got)
	}
	normalizationFailure := errors.New("normalize failed")
	got := combineWorkloadAndNormalizationError(workloadFailure, normalizationFailure)
	var exitErr *exitError
	if !errors.As(got, &exitErr) || exitErr.code != 9 || !strings.Contains(got.Error(), "workload failed") || !strings.Contains(got.Error(), "normalize failed") {
		t.Fatalf("expected exit code 9 and both causes, got %T %v", got, got)
	}
}

type supervisorArchiveEntry struct {
	name     string
	typeflag byte
	mode     int64
	body     []byte
	linkname string
}

func writeSupervisorArchive(t *testing.T, entries ...supervisorArchiveEntry) string {
	t.Helper()

	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		header := &tar.Header{
			Name:     entry.name,
			Typeflag: entry.typeflag,
			Mode:     entry.mode,
			Linkname: entry.linkname,
		}
		if entry.typeflag == tar.TypeReg || entry.typeflag == tar.TypeRegA {
			header.Size = int64(len(entry.body))
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatalf("write tar header for %q: %v", entry.name, err)
		}
		if len(entry.body) > 0 {
			if _, err := tarWriter.Write(entry.body); err != nil {
				t.Fatalf("write tar body for %q: %v", entry.name, err)
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}

	archivePath := filepath.Join(t.TempDir(), "payload.tar.gz")
	if err := os.WriteFile(archivePath, archive.Bytes(), 0o600); err != nil {
		t.Fatalf("write workload archive: %v", err)
	}
	return archivePath
}

func runCommandForExitError(t *testing.T, cmd *exec.Cmd) error {
	t.Helper()

	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected command to fail: %#v", cmd.Args)
	}
	return err
}
