package scripts_test

// Tests for the systemd drop-in that the ARS, EGS and AGS hardening helpers and
// the Vault service-user migration write. It names the account that systemd
// runs the service under, so a helper restarts the service only when the whole
// drop-in is in place and systemd has loaded it.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type serviceDropinHelper struct {
	service string
	run     func(t *testing.T, env []string, body string) ([]byte, error)
	// dropin is what the helper writes.
	dropin string
}

var serviceDropinHelpers = []serviceDropinHelper{
	{service: "ars", run: runSourcedARSHardeningHelper, dropin: "[Service]\nUser=ars\nGroup=ars\nUMask=0027\n"},
	{service: "egs", run: runSourcedEGSHardeningHelper, dropin: "[Service]\nUser=egs\nGroup=egs\nUMask=0027\n"},
	{service: "ags", run: runSourcedAGSHardeningHelper, dropin: "[Service]\nUser=ags\nGroup=ags\n"},
}

// serviceDropinHost is a stand-in for the host of one helper. Its systemctl
// writes down each call with the drop-in's mode and content at that moment.
type serviceDropinHost struct {
	helper                   serviceDropinHelper
	bin, folder, dropin, log string
}

func newServiceDropinHost(t *testing.T, helper serviceDropinHelper) *serviceDropinHost {
	t.Helper()
	root := t.TempDir()
	h := &serviceDropinHost{helper: helper, bin: filepath.Join(root, "bin"), folder: filepath.Join(root, helper.service+".service.d"), log: filepath.Join(root, "systemctl.log")}
	h.dropin = filepath.Join(h.folder, "10-account.conf")
	if err := os.Mkdir(h.bin, 0o755); err != nil {
		t.Fatal(err)
	}
	serviceFileGetent(t, h.bin, "root", serviceFileGroup(t))
	writeExecutable(t, h.bin, "systemctl", fmt.Sprintf(`#!/bin/sh
[ "$1" = daemon-reload ] || [ "$1" = enable ] || [ "$1" = restart ] || exit 0
{
  printf '%%s, %%s\n' "$*" "$(ls -ld %[1]q 2>&1 | cut -c1-10)"
  cat %[1]q
} >>%[2]q 2>&1
[ "$1" != "$SERVICE_DROPIN_TEST_FAIL" ]
`, h.dropin, h.log))
	return h
}

// main runs the helper's main. Its drop-in step is the real one, and every
// other step passes at once.
func (h *serviceDropinHost) main(t *testing.T, env ...string) (string, error) {
	t.Helper()
	prefix := "remote_alpha_" + h.helper.service + "_hardening"
	output, err := h.helper.run(t, envWithPath(h.bin, append(env, "REMOTE_ALPHA_SUMMARY_PATH="+filepath.Join(filepath.Dir(h.folder), "summary.json"))...), fmt.Sprintf(`
%[1]s_expected_service_dropin_dir=%[2]q
%[1]s_expected_service_dropin_path=%[3]q
for step in $(compgen -A function remote_alpha_); do
  case "${step}" in
    %[1]s_main | %[1]s_defaults | %[1]s_init_expected_slice_inputs | %[1]s_parse_args | %[1]s_write_dropin | remote_alpha_write_service_file) ;;
    *) eval "${step}() { return 0; }" ;;
  esac
done
%[1]s_json_field() {
  local file="${1##*/}"
  case "$2" in
    tls.cert_file) echo "${REMOTE_ALPHA_TLS_CERT_PATH}" ;;
    tls.key_file) echo "${REMOTE_ALPHA_TLS_KEY_PATH}" ;;
    tls.client_ca_file) echo "${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}" ;;
    effective_user | effective_group) echo "${file%%-service.json}" ;;
    active | enabled) echo true ;;
    *) echo pass ;;
  esac
}
%[1]s_ds_not_in_docker_group() { echo true; }
%[1]s_passwordless_sudo_for_ds() { echo false; }
%[1]s_main`, prefix, h.folder, h.dropin))
	return string(output), err
}

func (h *serviceDropinHost) requireSystemctl(t *testing.T, want ...string) {
	t.Helper()
	var got string
	if data, err := os.ReadFile(h.log); err == nil {
		got = string(data)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if got != strings.Join(want, "") {
		t.Errorf("systemctl was called like this:\n%swant:\n%s", got, strings.Join(want, ""))
	}
}

func TestRemoteAlphaServiceDropinIsInPlaceBeforeTheRestart(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		for _, old := range []string{"none", "a file", "a link"} {
			t.Run(helper.service+" over "+old, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				other := filepath.Join(filepath.Dir(h.folder), "other.conf")
				if old != "none" {
					if err := os.Mkdir(h.folder, 0o755); err != nil {
						t.Fatal(err)
					}
					target := h.dropin
					if old == "a link" {
						target = other
						if err := os.Symlink(other, h.dropin); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(target, []byte("old\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}

				if output, err := h.main(t); err != nil {
					t.Fatalf("the helper failed: %v\n%s", err, output)
				}
				h.requireSystemctl(t,
					"daemon-reload, -rw-r--r--\n"+helper.dropin,
					"enable "+helper.service+".service, -rw-r--r--\n"+helper.dropin,
					"restart "+helper.service+".service, -rw-r--r--\n"+helper.dropin,
				)
				requireFolderHolds(t, h.folder, "10-account.conf")
				if info, err := os.Stat(h.folder); err != nil || info.Mode().Perm() != 0o755 {
					t.Errorf("the drop-in folder: %v, %v; want mode 0755", info, err)
				}
				if old == "a link" && mustRead(t, other) != "old\n" {
					t.Errorf("the write followed the link at the drop-in's name")
				}
			})
		}
	}
}

// serviceDropinFullDisk fails the sync of the new file, or of its folder.
const serviceDropinFullDisk = `import errno, os, stat, sys
sync = os.fsync
def fsync(fd):
    if stat.S_ISDIR(os.fstat(fd).st_mode) is %s:
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
    sync(fd)
os.fsync = fsync
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`

func TestRemoteAlphaServiceDropinFailureLeavesTheServiceAlone(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, h *serviceDropinHost)
		env     string
		// cause is in the output, and want is the start of its last line.
		cause, want string
		// wrote says that the drop-in has its new content, and mode is its mode.
		wrote bool
		mode  string
		// calls are the systemctl calls up to the failure.
		calls []string
	}{
		{
			name: "no folder",
			prepare: func(t *testing.T, h *serviceDropinHost) {
				if err := os.RemoveAll(h.folder); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(h.folder, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			cause: "mkdir: ", want: "cannot write ",
		},
		{
			name: "no room for the file",
			prepare: func(t *testing.T, h *serviceDropinHost) {
				serviceFilePython(t, h.bin, fmt.Sprintf(serviceDropinFullDisk, "False"))
			},
			cause: "No space left on device; the file was not changed\n", want: "cannot write ", mode: "-rw-r--r--",
		},
		{
			name: "the folder is not synced",
			prepare: func(t *testing.T, h *serviceDropinHost) {
				serviceFilePython(t, h.bin, fmt.Sprintf(serviceDropinFullDisk, "True"))
			},
			cause: "its folder cannot be synced to disk: No space left on device; ", want: "cannot write ", wrote: true, mode: "-rw-r-----",
		},
		{
			name: "no mode",
			prepare: func(t *testing.T, h *serviceDropinHost) {
				writeExecutable(t, h.bin, "chmod", "#!/bin/sh\necho 'chmod: no' >&2\nexit 1\n")
			},
			cause: "chmod: no\n", want: "cannot write ", wrote: true, mode: "-rw-r-----",
		},
		{
			name:    "systemd does not load it",
			prepare: func(*testing.T, *serviceDropinHost) {},
			env:     "SERVICE_DROPIN_TEST_FAIL=daemon-reload",
			want:    "systemd cannot load ", wrote: true, mode: "-rw-r--r--", calls: []string{"daemon-reload"},
		},
	} {
		for _, helper := range serviceDropinHelpers {
			t.Run(tc.name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				if err := os.Mkdir(h.folder, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(h.dropin, []byte("old\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				tc.prepare(t, h)

				output, err := h.main(t, tc.env)
				if want := tc.want + h.dropin + "; " + helper.service + ".service was not restarted\n"; err == nil || !strings.HasSuffix(output, want) || !strings.Contains(output, tc.cause) {
					t.Errorf("the helper ended with %v and said %q; want a failure that names %q and ends with %q", err, output, tc.cause, want)
				}
				content := "old\n"
				if tc.wrote {
					content = helper.dropin
				}
				var calls []string
				for _, call := range tc.calls {
					calls = append(calls, call+", "+tc.mode+"\n"+content)
				}
				h.requireSystemctl(t, calls...)
				if tc.mode == "" {
					return
				}
				if got := mustRead(t, h.dropin); got != content {
					t.Errorf("the drop-in holds %q, want %q", got, content)
				}
				if info, err := os.Stat(h.dropin); err != nil || info.Mode().String() != tc.mode {
					t.Errorf("the drop-in: %v, %v; want mode %s", info, err, tc.mode)
				}
				requireFolderHolds(t, h.folder, "10-account.conf")
			})
		}
	}
}

// The Vault migration writes its drop-in from Python, in the same way.
func TestRemoteAlphaVaultServiceDropinIsWholeBeforeTheRestart(t *testing.T) {
	const old, dropin = "[Service]\nUser=other\n", "[Service]\nUser=vault\nGroup=vault\nUMask=0027\n"
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, bin string, fixture vaultServiceUserMigrationFixture)
		// want is in the summary's result after a failure, with the drop-in's
		// folder for %[1]s and its path for %[2]s.
		want    string
		content string
	}{
		{name: "an older drop-in", content: dropin, prepare: func(*testing.T, string, vaultServiceUserMigrationFixture) {}},
		{name: "no drop-in", content: dropin, prepare: func(t *testing.T, _ string, fixture vaultServiceUserMigrationFixture) {
			if err := os.RemoveAll(fixture.ServiceDropInDir); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a link", content: dropin, prepare: func(t *testing.T, bin string, fixture vaultServiceUserMigrationFixture) {
			other := filepath.Join(bin, "other.conf")
			if err := os.Rename(fixture.ServiceDropInPath, other); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, fixture.ServiceDropInPath); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if got := mustRead(t, other); got != old {
					t.Errorf("the write followed the link at the drop-in's name: %q", got)
				}
			})
		}},
		{
			name: "no folder", want: "cannot make %[1]s: install: no; vault.service was not restarted", content: old,
			prepare: func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
				writeExecutable(t, bin, "install", "#!/bin/sh\necho 'install: no' >&2\nexit 1\n")
			},
		},
		{
			name: "no room for the file", want: "cannot write %[2]s: No space left on device; vault.service was not restarted", content: old,
			prepare: func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
				serviceFilePython(t, bin, fmt.Sprintf(serviceDropinFullDisk, "False"))
			},
		},
		{
			name: "the folder is not synced", want: "cannot write %[2]s: No space left on device; vault.service was not restarted", content: dropin,
			prepare: func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
				serviceFilePython(t, bin, fmt.Sprintf(serviceDropinFullDisk, "True"))
			},
		},
		{
			name: "systemd does not load it", want: "systemctl: no", content: dropin,
			prepare: func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
				real := filepath.Join(bin, "systemctl-stand-in")
				if err := os.Rename(filepath.Join(bin, "systemctl"), real); err != nil {
					t.Fatal(err)
				}
				writeExecutable(t, bin, "systemctl", fmt.Sprintf("#!/bin/sh\n[ \"$1\" = daemon-reload ] && { echo 'systemctl: no' >&2; exit 1; }\nexec %q \"$@\"\n", real))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			bin, log, summary := filepath.Join(root, "bin"), filepath.Join(root, "mutations.log"), filepath.Join(root, "summary.json")
			fixture := setupVaultServiceUserMigrationFixture(t, root)
			for _, dir := range []string{bin, fixture.ServiceDropInDir} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			setupFakeVaultServiceUserMigrationCommands(t, bin, fakeVaultServiceUserAccount{
				Present: true, UID: os.Getuid(), GID: os.Getgid(), GroupName: "vault",
			}, fixture, log)
			for path, content := range map[string]string{fixture.ServiceDropInPath: old, log: ""} {
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			tc.prepare(t, bin, fixture)

			output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(bin, "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+log), fmt.Sprintf(
				"remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q",
				summary, filepath.Join(root, "preflight.json"), fixture.BackupRootDir, fixture.ESConfigPath, fixture.HealthEnvPath))
			var calls []string
			for _, line := range strings.Split(mustRead(t, log), "\n") {
				if strings.HasPrefix(line, "systemctl ") {
					calls = append(calls, line)
				}
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("the migration failed: %v\n%s", err, output)
				}
				if want := []string{"systemctl daemon-reload", "systemctl restart vault.service"}; !slices.Equal(calls, want) {
					t.Errorf("systemctl was called with %q, want %q", calls, want)
				}
			} else {
				if want := strings.NewReplacer("%[1]s", fixture.ServiceDropInDir, "%[2]s", fixture.ServiceDropInPath).Replace(tc.want); err == nil ||
					nestedMap(t, readJSONFile(t, summary), "result")["summary"] != want {
					t.Errorf("the migration ended with %v and the summary's result %v; want a failure that says %q", err, nestedMap(t, readJSONFile(t, summary), "result"), want)
				}
				if len(calls) != 0 {
					t.Errorf("systemctl was called with %q after the failure", calls)
				}
			}
			if got := mustRead(t, fixture.ServiceDropInPath); got != tc.content {
				t.Errorf("the drop-in holds %q, want %q", got, tc.content)
			}
			if info, err := os.Lstat(fixture.ServiceDropInPath); err != nil || info.Mode() != 0o644 {
				t.Errorf("the drop-in: %v, %v; want a file with mode 0644", info, err)
			}
			requireFolderHolds(t, fixture.ServiceDropInDir, "10-account.conf")
		})
	}
}

// Every hardening helper that writes a drop-in is in the list above.
func TestRemoteAlphaServiceDropinHelpersAreListed(t *testing.T) {
	var got, want []string
	for _, path := range shellScripts(t) {
		if strings.Contains(mustRead(t, path), "_write_dropin() {") {
			got = append(got, path)
		}
	}
	for _, helper := range serviceDropinHelpers {
		want = append(want, "scripts/internal/remote_alpha_harden_"+helper.service+"_service.sh")
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("these scripts define a drop-in step: %q; the tests run %q", got, want)
	}
}
