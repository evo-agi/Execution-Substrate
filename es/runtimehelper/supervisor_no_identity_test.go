package runtimehelper

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/es/internal/ownershipnorm"
)

func TestParseSupervisorArgsReadsTheOptionsOfARunWithoutAnIdentity(t *testing.T) {
	required := []string{
		"--payload-archive", "/execution/artifact.tar.gz",
		"--work-dir", "/execution/run/work",
		"--result-dir", "/execution/run/result",
		"--entrypoint", "/execution/run/work/entrypoint",
	}
	parse := func(options ...string) (supervisorConfig, error) {
		return parseSupervisorArgs(append(append([]string{}, required...), options...))
	}

	// Without the options a run has an identity and no folder of its own.
	cfg, err := parse("--", "--no-identity", "--closed-dir", "/secrets")
	if err != nil || cfg.noIdentity || cfg.privateDirs != nil || cfg.closedDirs != nil {
		t.Fatalf("options after -- are the workload's: %+v, %v", cfg, err)
	}
	if want := []string{"--no-identity", "--closed-dir", "/secrets"}; !reflect.DeepEqual(cfg.workloadArgv, want) {
		t.Fatalf("workload arguments = %q, want %q", cfg.workloadArgv, want)
	}

	cfg, err = parse("--no-identity",
		"--private-dir", "/execution/run/home", "--private-dir", "/execution/run/tmp",
		"--closed-dir", "/alloc", "--closed-dir", "/secrets", "--", "arg")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.noIdentity ||
		!reflect.DeepEqual(cfg.privateDirs, []string{"/execution/run/home", "/execution/run/tmp"}) ||
		!reflect.DeepEqual(cfg.closedDirs, []string{"/alloc", "/secrets"}) ||
		!reflect.DeepEqual(cfg.workloadArgv, []string{"arg"}) {
		t.Fatalf("parsed %+v", cfg)
	}

	for _, option := range []string{"--private-dir", "--closed-dir"} {
		for _, value := range []string{"", "secrets", "./secrets"} {
			if _, err := parse(option, value); err == nil || !strings.Contains(err.Error(), "must be an absolute path") {
				t.Errorf("%s %q: %v, want a refusal", option, value, err)
			}
		}
	}
}

func TestRefuseIdentityEnvironmentRefusesEveryPartOfAnIdentity(t *testing.T) {
	// What an agent run gets from ES, Nomad and Docker.
	allowed := []string{
		"EXEC_ARTIFACT_DIGEST=sha256:aa", "EXEC_RUN_ID=run-1", "EXEC_WORK_DIR=/execution/run/work",
		"SERVICE_ID=execution", "HOME=/execution/run/home", "TMPDIR=/execution/run/tmp",
		"PATH=/usr/bin:/bin", "HOSTNAME=c", "NOMAD_SECRETS_DIR=/secrets", "NOMAD_ALLOC_ID=a",
		// Names that only look like one, or that hold one in their value.
		"MY_VAULT_ADDR=x", "NOTE=VAULT_TOKEN=x", "EXEC_MODEL_API_URL=https://model.internal",
		// An image may name its own certificates.
		"SSL_CERT_FILE=/etc/ssl/cert.pem",
	}
	if err := refuseIdentityEnvironment(allowed); err != nil {
		t.Fatalf("an environment without an identity: %v", err)
	}
	for _, entry := range []string{
		"EXEC_WORKLOAD_IDENTITY_ENDPOINT=unix:///run/es-runtime-identity/run-1/identity.sock",
		"EXEC_WORKLOAD_IDENTITY_ENDPOINT=",
		"EXEC_WORKLOAD_VAULT_AUTH_ROLE=service_execution",
		"EXEC_WORKLOAD_VAULT_JWT_AUDIENCE=vault",
		"EXEC_CODEX_CREDENTIAL_SOURCE=workload_vault",
		"VAULT_ADDR=https://vault.internal:8200",
		"VAULT_CACERT=/etc/ca.pem",
		"VAULT_TOKEN=x",
	} {
		name, _, _ := strings.Cut(entry, "=")
		err := refuseIdentityEnvironment(append(append([]string{}, allowed...), entry))
		want := "a run without an identity must not have the environment variable " + name + ": remove it from the image"
		if err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", entry, err, want)
		}
	}
}

func TestCloseToWorkloadClosesOnlyARealFolder(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	root := t.TempDir()
	folder := filepath.Join(root, "secrets")
	inside := filepath.Join(folder, "api.sock")
	if err := os.Mkdir(folder, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inside, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{folder, inside} {
		if err := os.Chmod(path, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	mode := func(path string) os.FileMode {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode()
	}

	link := filepath.Join(root, "link")
	if err := os.Symlink(folder, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, inside, filepath.Join(root, "missing")} {
		if err := closeToWorkload(path); err == nil {
			t.Errorf("%s is not a folder and was accepted", filepath.Base(path))
		}
	}
	if got := mode(folder).Perm(); got != 0o777 {
		t.Fatalf("the folder behind a link was changed to %04o", got)
	}

	if err := closeToWorkload(folder); err != nil {
		t.Fatal(err)
	}
	if got := mode(folder); got != os.ModeDir|0o700 {
		t.Fatalf("folder mode %v, want drwx------", got)
	}
	if got := mode(inside).Perm(); got != 0o777 {
		t.Fatalf("the content was changed to %04o", got)
	}
	// Nomad reads the logs of a run in the folder it owns, as that owner.
	if owner, err := directoryOwner(folder); err != nil || owner != os.Geteuid() {
		t.Fatalf("the folder's owner is now %d (%v), want %d as before", owner, err, os.Geteuid())
	}
}

func TestPostWorkloadNormalizationTakesBackPrivateFoldersUnread(t *testing.T) {
	cfg, _ := newPostWorkloadNormalizationFixture(t, "run-1234123412341234")
	home := filepath.Join(filepath.Dir(cfg.workDir), "home")
	left := filepath.Join(home, "left")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	// Normalization refuses a symlink in the result folder. Here it is the
	// workload's own business.
	if err := os.Symlink("/etc/passwd", left); err != nil {
		t.Fatal(err)
	}
	cfg.privateDirs = []string{home}

	// However the workload ended: the second call below is for one that ended
	// by itself.
	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadTimedOut); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if info, err := os.Lstat(home); err != nil || info.Mode() != os.ModeDir|0o700 {
		t.Fatalf("private folder after the run: %v, %v", info, err)
	}
	if target, err := os.Readlink(left); err != nil || target != "/etc/passwd" {
		t.Fatalf("content of the private folder: %q, %v", target, err)
	}

	// A workload that put something else in the folder's place fails the run:
	// the supervisor then no longer knows what it hands back.
	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", home); err != nil {
		t.Fatal(err)
	}
	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err == nil || !strings.Contains(err.Error(), "take back private workload dir") {
		t.Fatalf("a link in the folder's place: %v", err)
	}
}

func TestPrepareActiveWorkloadVisibilityWithoutTrustFilesKeepsThePlatformFolderClosed(t *testing.T) {
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-9999888877776666")
	if err := os.Chmod(platformDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// Set by the image, not by ES: with an identity this is an error.
	t.Setenv("SSL_CERT_FILE", "/etc/ssl/cert.pem")
	if err := prepareActiveWorkloadVisibility(cfg.workDir, platformDir, false); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	for path, want := range map[string]os.FileMode{filepath.Dir(cfg.workDir): activeRunTraversalDirMode, platformDir: 0o750} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v, want %04o", path, info, err, want)
		}
	}
	if err := prepareActiveWorkloadVisibility(cfg.workDir, platformDir, true); err == nil {
		t.Fatal("with an identity, a certificate file outside the platform folder was accepted")
	}
}
