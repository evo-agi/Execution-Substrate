package scripts_test

// Tests for the systemd drop-in that the ARS, EGS and AGS hardening helpers and
// the Vault service-user migration write. It names the account that systemd
// runs the service under, so a helper restarts the service only when the whole
// drop-in is in place and systemd uses it, and then looks at the account that
// the service's process has.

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

// serviceDropinPID is the service's main process in the stand-ins.
const serviceDropinPID = "4242"

// serviceDropinHost is a stand-in for the host of one helper. Its systemctl
// writes down each call that changes something, with the drop-in's mode and
// content at that moment. It shows the settings that it loaded last, after
// which SERVICE_DROPIN_TEST_OTHER_FILE comes, and a process that has their
// account once the helper's probes have run.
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
setting() {
  sed -n "s/^$1=//p" %[3]q | tail -n 1
}
case "$*" in
  "show %[4]s.service -p MainPID --value")
    echo "${SERVICE_DROPIN_TEST_MAIN_PID-%[5]s}"
    ;;
  "show %[4]s.service -p "*)
    # systemd has its own order.
    for name in UMask User Group; do
      case "$* " in *" -p $name "*) echo "$name=$(setting "$name")" ;; esac
    done
    ;;
  daemon-reload | enable* | restart*)
    {
      printf '%%s, %%s\n' "$*" "$(ls -ld %[1]q 2>&1 | cut -c1-10)"
      cat %[1]q
    } >>%[2]q 2>&1
    ;;
esac
if [ "$1" = daemon-reload ]; then
  { echo UMask=0022; cat %[1]q; echo "$SERVICE_DROPIN_TEST_OTHER_FILE"; } >%[3]q
fi
[ "$1" != "$SERVICE_DROPIN_TEST_FAIL" ]
`, h.dropin, h.log, filepath.Join(root, "loaded"), helper.service, serviceDropinPID))
	writeExecutable(t, h.bin, "stat", fmt.Sprintf(`#!/bin/sh
case "$*" in
  '-c %%U:%%G /proc/%s') [ ! -e %q ] || { echo "${SERVICE_DROPIN_TEST_PROCESS-%[3]s:%[3]s}"; exit 0; } ;;
  '-c %%U:%%G /proc/') ;;
  *) exit 1 ;;
esac
echo root:root
`, serviceDropinPID, h.probed(), helper.service))
	return h
}

// probed is a file that the stand-in for the health probe makes.
func (h *serviceDropinHost) probed() string {
	return filepath.Join(filepath.Dir(h.folder), "probed")
}

// main runs the helper's main. Its steps for the drop-in and for the account of
// the process are the real ones, and every other step passes at once. It
// returns what the helper wrote on standard error.
func (h *serviceDropinHost) main(t *testing.T, env ...string) (string, error) {
	t.Helper()
	prefix := "remote_alpha_" + h.helper.service + "_hardening"
	output, err := h.helper.run(t, envWithPath(h.bin, append(env, "REMOTE_ALPHA_SUMMARY_PATH="+filepath.Join(filepath.Dir(h.folder), "summary.json"))...), fmt.Sprintf(`
%[1]s_expected_service_dropin_dir=%[2]q
%[1]s_expected_service_dropin_path=%[3]q
for step in $(compgen -A function remote_alpha_); do
  case "${step}" in
    %[1]s_main | %[1]s_defaults | %[1]s_init_expected_slice_inputs | %[1]s_parse_args | %[1]s_write_dropin | %[1]s_dropin_is_loaded | %[1]s_process_account | remote_alpha_write_service_file) ;;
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
%[1]s_health_probe_meta() { : >%[4]q; }
umask "${SERVICE_DROPIN_TEST_UMASK:-022}"
%[1]s_main >%[5]q`, prefix, h.folder, h.dropin, h.probed(), filepath.Join(filepath.Dir(h.folder), "stdout")))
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

// serviceDropinFullDisk fails the sync of the new file once it holds something,
// or of its folder.
const serviceDropinFullDisk = `import errno, os, stat, sys
sync = os.fsync
def fsync(fd):
    info = os.fstat(fd)
    folder = stat.S_ISDIR(info.st_mode)
    if folder is %s and (folder or info.st_size):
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
			cause: "install: ", want: "cannot write ",
		},
		{
			name: "the folder does not get its mode",
			prepare: func(t *testing.T, h *serviceDropinHost) {
				writeExecutable(t, h.bin, "install", "#!/bin/sh\necho 'install: no' >&2\nexit 1\n")
			},
			cause: "install: no\n", want: "cannot write ", mode: "-rw-r--r--",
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

// Another drop-in, or one of the same name in another folder, can give the
// service another account or umask.
func TestRemoteAlphaServiceDropinThatSystemdDoesNotUseLeavesTheServiceAlone(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		for name, env := range map[string]string{
			"another user":          "SERVICE_DROPIN_TEST_OTHER_FILE=User=root",
			"no user":               "SERVICE_DROPIN_TEST_OTHER_FILE=User=",
			"a longer user":         "SERVICE_DROPIN_TEST_OTHER_FILE=User=" + helper.service + "2",
			"another group":         "SERVICE_DROPIN_TEST_OTHER_FILE=Group=root",
			"another umask":         "SERVICE_DROPIN_TEST_OTHER_FILE=UMask=0022",
			"systemd does not tell": "SERVICE_DROPIN_TEST_FAIL=show",
		} {
			t.Run(name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				output, err := h.main(t, env)
				if name == "another umask" && !strings.Contains(helper.dropin, "UMask=") {
					if err != nil {
						t.Errorf("the drop-in sets no umask, and the helper failed: %v\n%s", err, output)
					}
					return
				}
				unit := helper.service + ".service"
				if want := "systemd does not use every setting in " + h.dropin + ", find the file that overrides it with: systemctl cat " + unit + "; " + unit + " was not restarted\n"; err == nil || output != want {
					t.Errorf("the helper ended with %v and said %q; want a failure that says %q", err, output, want)
				}
				h.requireSystemctl(t, "daemon-reload, -rw-r--r--\n"+helper.dropin)
			})
		}
	}
}

// The unit can name the right account and the process still have another one.
func TestRemoteAlphaServiceProcessWithAnotherAccountFails(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		own := helper.service + ":" + helper.service
		for name, tc := range map[string]struct{ env, account string }{
			"root":                  {"SERVICE_DROPIN_TEST_PROCESS=root:root", "root:root"},
			"another user":          {"SERVICE_DROPIN_TEST_PROCESS=root:" + helper.service, "root:" + helper.service},
			"another group":         {"SERVICE_DROPIN_TEST_PROCESS=" + helper.service + ":root", helper.service + ":root"},
			"no process":            {"SERVICE_DROPIN_TEST_MAIN_PID=0", "no account"},
			"no answer":             {"SERVICE_DROPIN_TEST_MAIN_PID=", "no account"},
			"a process that ended":  {"SERVICE_DROPIN_TEST_MAIN_PID=4243", "no account"},
			"its account, no fault": {"", own},
		} {
			t.Run(name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				output, err := h.main(t, tc.env)
				h.requireSystemctl(t,
					"daemon-reload, -rw-r--r--\n"+helper.dropin,
					"enable "+helper.service+".service, -rw-r--r--\n"+helper.dropin,
					"restart "+helper.service+".service, -rw-r--r--\n"+helper.dropin,
				)
				if tc.account == own {
					if err != nil {
						t.Errorf("the helper failed: %v\n%s", err, output)
					}
					return
				}
				requireServiceProcessFailure(t, helper.service, tc.account, "", output, err)
			})
		}
	}

	// The whole tools, whose summary names the account of the process.
	for service, run := range map[string]func(*testing.T, string, string){
		"ars": runARSHardeningWithProcess, "egs": runEGSHardeningWithProcess, "ags": runAGSHardeningWithProcess,
	} {
		t.Run("the whole tool, "+service, func(t *testing.T) {
			t.Parallel()
			run(t, "", "root:daemon")
		})
	}
}

// requireServiceProcessFailure checks a helper that found another account than
// the service's own at its process. Without a summary path, no summary is
// expected.
func requireServiceProcessFailure(t *testing.T, service, account, summaryPath, output string, err error) {
	t.Helper()
	want := "the main process of " + service + ".service runs as " + account + ", not as " + service + ":" + service + "; read its unit with: systemctl cat " + service + ".service\n"
	if err == nil || !strings.HasPrefix(output, want) || !strings.Contains(output, " hardening finished with validation failures; see ") {
		t.Errorf("the helper ended with %v and said %q; want a failure that starts with %q", err, output, want)
	}
	if summaryPath == "" {
		return
	}
	user, group, _ := strings.Cut(account, ":")
	if got := nestedMap(t, readJSONFile(t, summaryPath), "service"); got["user"] != user || got["group"] != group {
		t.Errorf("the summary says that %s runs as %v:%v, want %s", service, got["user"], got["group"], account)
	}
}

// Whoever can write in the folder decides what systemd runs as root, so its
// mode does not depend on the caller's umask, and an older folder gets it too.
func TestRemoteAlphaServiceDropinFolderIsClosedToOthers(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		for _, old := range []bool{false, true} {
			for _, umask := range []string{"000", "022", "077"} {
				t.Run(fmt.Sprintf("%s, old folder %t, umask %s", helper.service, old, umask), func(t *testing.T) {
					h := newServiceDropinHost(t, helper)
					if old {
						if err := os.Mkdir(h.folder, 0o755); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(h.folder, 0o777); err != nil {
							t.Fatal(err)
						}
					}
					if output, err := h.main(t, "SERVICE_DROPIN_TEST_UMASK="+umask); err != nil {
						t.Fatalf("the helper failed: %v\n%s", err, output)
					}
					for path, want := range map[string]os.FileMode{h.folder: os.ModeDir | 0o755, h.dropin: 0o644} {
						if info, err := os.Lstat(path); err != nil || info.Mode() != want {
							t.Errorf("%s: %v, %v; want mode %v", path, info, err, want)
						}
					}
				})
			}
		}
	}
}

// The Vault migration writes its drop-in from Python, in the same way.
func TestRemoteAlphaVaultServiceDropinIsWholeBeforeTheRestart(t *testing.T) {
	const (
		old, dropin = "[Service]\nUser=other\n", "[Service]\nUser=vault\nGroup=vault\nUMask=0027\n"
		notUsed     = "systemd does not use every setting in %[2]s, find the file that overrides it with: systemctl cat vault.service; vault.service was not restarted"
		process     = "the main process of vault.service runs as %s, not as vault:vault; read its unit with: systemctl cat vault.service"
	)
	reload := []string{"systemctl daemon-reload"}
	restart := append(reload, "systemctl restart vault.service")
	none := func(*testing.T, string, vaultServiceUserMigrationFixture) {}
	// systemctlFails lets systemctl fail when a condition holds. $log has the
	// calls so far.
	systemctlFails := func(when string) func(*testing.T, string, vaultServiceUserMigrationFixture) {
		return func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
			real := filepath.Join(bin, "systemctl-stand-in")
			if err := os.Rename(filepath.Join(bin, "systemctl"), real); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, bin, "systemctl", fmt.Sprintf("#!/bin/sh\nlog=$REMOTE_ALPHA_TEST_MUTATION_LOG_PATH\nif %s; then\n  echo 'systemctl: no' >&2\n  exit 1\nfi\nexec %q \"$@\"\n", when, real))
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, bin string, fixture vaultServiceUserMigrationFixture)
		// want is in the summary's result after a failure, with the drop-in's
		// folder for %[1]s and its path for %[2]s.
		want    string
		content string
		env     string
		// calls are the systemctl calls up to the failure.
		calls []string
	}{
		{name: "an older drop-in", content: dropin, calls: restart, prepare: none},
		{name: "no drop-in", content: dropin, calls: restart, prepare: func(t *testing.T, _ string, fixture vaultServiceUserMigrationFixture) {
			if err := os.RemoveAll(fixture.ServiceDropInDir); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a link", content: dropin, calls: restart, prepare: func(t *testing.T, bin string, fixture vaultServiceUserMigrationFixture) {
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
			name: "no folder and no reason", want: "cannot make %[1]s: exit status 7; vault.service was not restarted", content: old,
			prepare: func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
				writeExecutable(t, bin, "install", "#!/bin/sh\nexit 7\n")
			},
		},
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
			name: "the folder is not synced", want: "%[2]s is written, but its folder cannot be synced to disk: No space left on device; vault.service was not restarted", content: dropin,
			prepare: func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
				serviceFilePython(t, bin, fmt.Sprintf(serviceDropinFullDisk, "True"))
			},
		},
		{
			name: "a disk that became read-only", want: "cannot write %[2]s: Read-only file system; vault.service was not restarted", content: old,
			prepare: func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
				serviceFilePython(t, bin, `import errno, os, sys
def refuse(call):
    def refused(path, *args, **kwargs):
        if str(path).endswith(".tmp"):
            raise OSError(errno.EROFS, os.strerror(errno.EROFS), str(path))
        return call(path, *args, **kwargs)
    return refused
os.open, os.unlink = refuse(os.open), refuse(os.unlink)
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`)
			},
		},
		{name: "another file gives the user", want: notUsed, content: dropin, env: "REMOTE_ALPHA_TEST_SYSTEMD_USER=root", calls: reload, prepare: none},
		{name: "another file gives the group", want: notUsed, content: dropin, env: "REMOTE_ALPHA_TEST_SYSTEMD_GROUP=root", calls: reload, prepare: none},
		{name: "another file gives the umask", want: notUsed, content: dropin, env: "REMOTE_ALPHA_TEST_SYSTEMD_UMASK=0022", calls: reload, prepare: none},
		{name: "a file of the same name hides it", want: notUsed, content: dropin, env: "REMOTE_ALPHA_TEST_SYSTEMCTL_IGNORE_DROPIN=true", calls: reload, prepare: none},
		{name: "the process is root's", want: fmt.Sprintf(process, "root:root"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=root:root", calls: restart, prepare: none},
		{name: "the process has another group", want: fmt.Sprintf(process, "vault:root"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=vault:root", calls: restart, prepare: none},
		{name: "the process ended", want: fmt.Sprintf(process, "unknown"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=", calls: restart, prepare: none},
		{name: "no process", want: fmt.Sprintf(process, "no account"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_MAIN_PID=0", calls: restart, prepare: none},
		{name: "systemd does not load it", want: "systemd cannot load %[2]s: systemctl: no; vault.service was not restarted", content: dropin, prepare: systemctlFails(`[ "$1" = daemon-reload ]`)},
		{name: "systemd does not tell what it uses", want: "systemctl show vault failed; vault.service was not restarted", content: dropin, calls: reload, prepare: systemctlFails(`[ "$1" = show ] && grep -q daemon-reload "$log"`)},
		{name: "systemd does not tell the process", want: "systemctl show vault failed", content: dropin, calls: restart, prepare: systemctlFails(`[ "$1" = show ] && grep -q restart "$log"`)},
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

			output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(bin, "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+log, tc.env), fmt.Sprintf(
				"remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q",
				summary, filepath.Join(root, "preflight.json"), fixture.BackupRootDir, fixture.ESConfigPath, fixture.HealthEnvPath))
			var calls []string
			for _, line := range strings.Split(mustRead(t, log), "\n") {
				if strings.HasPrefix(line, "systemctl ") {
					calls = append(calls, line)
				}
			}
			result := nestedMap(t, readJSONFile(t, summary), "result")
			if tc.want == "" {
				if err != nil || result["status"] != "applied" || result["ok"] != true {
					t.Fatalf("the migration failed: %v, %v\n%s", err, result, output)
				}
			} else if want := strings.NewReplacer("%[1]s", fixture.ServiceDropInDir, "%[2]s", fixture.ServiceDropInPath).Replace(tc.want); err == nil ||
				result["summary"] != want || result["status"] != "post_apply_validation_failed" || result["ok"] != false {
				t.Errorf("the migration ended with %v and the summary's result %v; want a failure that says %q", err, result, want)
			}
			if !slices.Equal(calls, tc.calls) {
				t.Errorf("systemctl was called with %q, want %q", calls, tc.calls)
			}
			if got := mustRead(t, fixture.ServiceDropInPath); got != tc.content {
				t.Errorf("the drop-in holds %q, want %q", got, tc.content)
			}
			if info, err := os.Lstat(fixture.ServiceDropInPath); err != nil || info.Mode() != 0o644 {
				t.Errorf("the drop-in: %v, %v; want a file with mode 0644", info, err)
			}
			requireFolderHolds(t, fixture.ServiceDropInDir, "10-account.conf")
			if info, err := os.Stat(fixture.ServiceDropInDir); err != nil || info.Mode().Perm() != 0o755 {
				t.Errorf("the drop-in folder: %v, %v; want mode 0755", info, err)
			}
		})
	}
}

// A Vault that was not restarted after the reload still has its old account,
// and the unit does not show that.
func TestRemoteAlphaVaultServiceUserMigrationCheckOnlyReadsTheProcess(t *testing.T) {
	for _, tc := range []struct {
		name, env, account, unit string
		change                   bool
	}{
		{"vault's", "REMOTE_ALPHA_TEST_SYSTEMD_USER=vault", "vault:vault", "vault", false},
		{"root's", "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=root:root", "root:root", "vault", true},
		{"another group's", "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=vault:root", "vault:root", "vault", true},
		{"unknown", "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=", "unknown", "vault", true},
		{"none", "REMOTE_ALPHA_TEST_VAULT_MAIN_PID=0", "", "vault", false},
		{"vault's, and the unit's user is root", "REMOTE_ALPHA_TEST_SYSTEMD_USER=root", "vault:vault", "root", true},
		{"vault's, and the unit has another umask", "REMOTE_ALPHA_TEST_SYSTEMD_UMASK=0022", "vault:vault", "vault", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.vaultRunsAsVault(t)
			output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(f.fakeBin, "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=vault:vault", tc.env), fmt.Sprintf(
				"remote_alpha_migrate_vault_service_user_main --summary-path %q --es-config-path %q --healthcheck-env-path %q", f.preflight, f.ESConfigPath, f.HealthEnvPath))
			if err != nil {
				t.Fatalf("check-only failed: %v\n%s", err, output)
			}
			summary := readJSONFile(t, f.preflight)
			service := nestedMap(t, summary, "service")
			if got := nestedMap(t, service, "current_identity"); got["process_account"] != tc.account || got["effective_user"] != tc.unit {
				t.Errorf("the current identity is %v, want the unit's user %s and a process of %q", got, tc.unit, tc.account)
			}
			if got := nestedMap(t, service, "planned_identity")["change_required"]; got != tc.change {
				t.Errorf("change_required is %v, want %t", got, tc.change)
			}
			if got := slices.Contains(jsonStringSlice(t, nestedMap(t, summary, "plan")["mutation_scope"]), "systemd_dropin"); got != tc.change {
				t.Errorf("the plan has the drop-in: %t, want %t", got, tc.change)
			}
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
