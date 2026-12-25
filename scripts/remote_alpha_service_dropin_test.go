package scripts_test

// Tests for the systemd drop-in that the ARS, EGS and AGS hardening helpers and
// the Vault service-user migration write. It names the account that systemd
// runs the service under, so a helper restarts the service only when the whole
// drop-in is in place and systemd uses it, and then looks at the account that
// the service's process has.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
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

// serviceOtherUnits are shell functions of a stand-in for systemctl that knows
// loaded, which tells whether systemd reloaded. Each unit that needs the service
// has a line in SERVICE_DROPIN_TEST_NEEDING, or in the other one when systemd
// knows it only after the reload: its name, which ends with its state, and its
// Restart= and RestartSec=, if it has them.
const serviceOtherUnits = `
needing() {
  cat <<EOF
$SERVICE_DROPIN_TEST_NEEDING
EOF
  if loaded; then
    cat <<EOF
$SERVICE_DROPIN_TEST_NEEDING_AFTER_RELOAD
EOF
  fi
}
list_needing() {
  echo "$1"
  needing | sed '/^$/d; s/ .*//; s/^/  /'
}
unit_settings() {
  needing | while read -r unit restart delay; do
    if [ "$unit" = "$1" ] && [ "$restart" ]; then
      echo "Restart=$restart"
      echo "RestartUSec=$delay"
    fi
  done
  case "$1" in
    # systemd shows a name in quotes, and knows no unit of that name.
    *'"'*) echo ActiveState=inactive ;;
    *)
      sed 's/.*-\([a-z]*\)[.][a-z]*$/ActiveState=\1/' <<EOF
$1
EOF
      ;;
  esac
}
show_other() {
  # Like systemd, it shows what it is asked for, in an order of its own.
  unit_settings "$2" | while IFS== read -r name value; do
    case "$* " in *[\ =,]"$name"[\ ,]*) ;; *) continue ;; esac
    case "$*" in *--value*) echo "$value" ;; *) echo "$name=$value" ;; esac
  done
}
`

// systemctlWords is how systemd shows a list of paths.
func systemctlWords(paths ...string) string {
	words := make([]string, len(paths))
	for i, path := range paths {
		words[i] = path
		if strings.ContainsAny(path, ` \"`) {
			words[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(path) + `"`
		}
	}
	return strings.Join(words, " ")
}

// serviceDropinHost is a stand-in for the host of one helper. Its systemctl
// writes down each call that changes something, with the drop-in's mode and
// content at that moment, and ARS's helper also writes down when the state
// files change hands. It shows the settings that it loaded last, after
// which SERVICE_DROPIN_TEST_OTHER_FILE comes, and a process that has their
// account once the helper's probes have run. It knows the service's names by
// the links in the folder for units, which is also its $units. What the shell
// commands in SERVICE_DROPIN_TEST_ENABLE do comes with enable, and those in
// SERVICE_DROPIN_TEST_ENABLED set what it shows from then on.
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
	unitFile := filepath.Join(root, helper.service+".service")
	if err := os.WriteFile(unitFile, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	serviceFileGetent(t, h.bin, "root", serviceFileGroup(t))
	writeExecutable(t, h.bin, "systemctl", fmt.Sprintf(`#!/bin/sh
setting() {
  sed -n "s/^$1=//p" %[3]q | tail -n 1
}
loaded() { [ -e %[3]q ]; }
load() {
  {
    echo UMask=0022
    cat %[1]q
    echo "$SERVICE_DROPIN_TEST_OTHER_FILE"
    names=%[4]s.service
    for unit in "$units"/*.service; do
      case "$(readlink "$unit")" in %[4]s.service | */%[4]s.service) names="$names ${unit##*/}" ;; esac
    done
    echo "Names=$names"
  } >%[3]q
}
units=%[7]s
[ "$1" != enable ] || : >"$units/enabled"
[ ! -e "$units/enabled" ] || eval "$SERVICE_DROPIN_TEST_ENABLED"
`+serviceOtherUnits+`
case "$*" in
  "show %[4]s.service -p "*)
    # Like systemd, it shows what it is asked for, in an order of its own.
    for name in Restart RestartUSec BoundBy PropagatesStopTo ActiveState Names FragmentPath DropInPaths MainPID UMask User Group; do
      case "$* " in *" -p $name "*) ;; *) continue ;; esac
      case $name in
        BoundBy)
          value=$SERVICE_DROPIN_TEST_BOUND_BY
          ! loaded || value=$value$SERVICE_DROPIN_TEST_BOUND_BY_AFTER_RELOAD
          ;;
        DropInPaths)
          value=$SERVICE_DROPIN_TEST_DROPINS
          ! loaded || value=$value$SERVICE_DROPIN_TEST_DROPINS_AFTER_RELOAD
          ;;
        Names)
          value=%[4]s.service
          ! loaded || value=$(setting Names)
          ;;
        FragmentPath) value=${SERVICE_DROPIN_TEST_UNIT_FILE-%[6]s} ;;
        Restart) value=on-failure ;;
        RestartUSec) value=100ms ;;
        ActiveState) value=active ;;
        PropagatesStopTo) value=$SERVICE_DROPIN_TEST_PROPAGATES_STOP_TO ;;
        MainPID) value=${SERVICE_DROPIN_TEST_MAIN_PID-%[5]s} ;;
        *) value=$(setting "$name") ;;
      esac
      case "$* " in *" --value "*) printf '%%s\n' "$value" ;; *) printf '%%s\n' "$name=$value" ;; esac
    done
    ;;
  "show -p UnitPath --value") echo "${SERVICE_DROPIN_TEST_UNIT_PATH-%[7]s}" ;;
  "show "*) show_other "$@" ;;
  "list-dependencies --reverse --all --plain --full %[4]s.service") list_needing %[4]s.service ;;
  daemon-reload | enable* | stop* | reset-failed* | restart* | start*)
    {
      printf '%%s, %%s\n' "$*" "$(ls -ld %[1]q 2>&1 | cut -c1-10)"
      cat %[1]q
    } >>%[2]q 2>&1
    ;;
esac
case "$1" in
  daemon-reload) load ;;
  enable) eval "$SERVICE_DROPIN_TEST_ENABLE" ;;
esac
[ "$1" != "$SERVICE_DROPIN_TEST_FAIL" ] && [ "$*" != "$SERVICE_DROPIN_TEST_FAIL" ]
`, h.dropin, h.log, filepath.Join(root, "loaded"), helper.service, serviceDropinPID, unitFile, root))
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
// returns what the helper wrote on standard error. The first step that changes
// something leaves the file first-change.
func (h *serviceDropinHost) main(t *testing.T, env ...string) (string, error) {
	t.Helper()
	prefix := "remote_alpha_" + h.helper.service + "_hardening"
	output, err := h.helper.run(t, envWithPath(h.bin, append([]string{"REMOTE_ALPHA_SUMMARY_PATH=" + filepath.Join(filepath.Dir(h.folder), "summary.json")}, env...)...), fmt.Sprintf(`
%[1]s_expected_service_dropin_dir=%[2]q
%[1]s_expected_service_dropin_path=%[3]q
for step in $(compgen -A function remote_alpha_); do
  case "${step}" in
    %[1]s_main | %[1]s_defaults | %[1]s_init_expected_slice_inputs | %[1]s_parse_args | %[1]s_refuse_foreign_unit_files | %[1]s_refuse_bound_units | %[1]s_refuse_restarting_units | %[1]s_write_dropin | %[1]s_dropin_gives | %[1]s_check_next_start | %[1]s_restart_with_own_state | %[1]s_process_account | remote_alpha_remove_earlier_summary | remote_alpha_save_summary | remote_alpha_unit_links | remote_alpha_remove_new_unit_links | remote_alpha_write_service_file) ;;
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
%[1]s_write_summary() { echo 'the summary' >"$1"; [ -z "${SERVICE_DROPIN_TEST_FAIL_SUMMARY:-}" ]; }
%[1]s_ensure_group() { : >%[7]q; }
%[1]s_ds_not_in_docker_group() { echo true; }
%[1]s_passwordless_sudo_for_ds() { echo false; }
%[1]s_health_probe_meta() { : >%[4]q; [ -z "${SERVICE_DROPIN_TEST_PROBE_SIGNAL:-}" ] || kill -s "${SERVICE_DROPIN_TEST_PROBE_SIGNAL}" $$; }
%[1]s_apply_state_permissions() { echo state >>%[6]q; [ "$(grep -c '^state$' %[6]q)" != "${SERVICE_DROPIN_TEST_FAIL_STATE:-}" ]; }
umask "${SERVICE_DROPIN_TEST_UMASK:-022}"
%[1]s_main >%[5]q`, prefix, h.folder, h.dropin, h.probed(), filepath.Join(filepath.Dir(h.folder), "stdout"), h.log, filepath.Join(filepath.Dir(h.folder), "first-change")))
	return string(output), err
}

// requireSystemctl compares the calls. ARS's state files change hands first.
func (h *serviceDropinHost) requireSystemctl(t *testing.T, want ...string) {
	t.Helper()
	if h.helper.service == "ars" {
		want = append([]string{"state\n"}, want...)
	}
	h.requireLog(t, want...)
}

// requireLog compares the calls and the state files' changes.
func (h *serviceDropinHost) requireLog(t *testing.T, want ...string) {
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

// restarted are the calls of a helper that restarts its service.
func (h *serviceDropinHost) restarted() []string {
	unit, dropin := h.helper.service+".service", ", -rw-r--r--\n"+h.helper.dropin
	calls := []string{"daemon-reload" + dropin, "enable --no-reload " + unit + dropin, "daemon-reload" + dropin}
	if h.helper.service == "ars" {
		calls = append(calls, "stop --job-mode=ignore-dependencies "+unit+dropin, "state\n", "reset-failed "+unit+dropin)
	}
	return append(calls, "restart "+unit+dropin)
}

func TestRemoteAlphaServiceDropinIsInPlaceBeforeTheRestart(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		for _, old := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, older drop-in %t", helper.service, old), func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				if old {
					if err := os.Mkdir(h.folder, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(h.dropin, []byte("old\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}

				if output, err := h.main(t); err != nil {
					t.Fatalf("the helper failed: %v\n%s", err, output)
				}
				h.requireSystemctl(t, h.restarted()...)
				requireFolderHolds(t, h.folder, "10-account.conf")
				if info, err := os.Stat(h.folder); err != nil || info.Mode().Perm() != 0o755 {
					t.Errorf("the drop-in folder: %v, %v; want mode 0755", info, err)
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
// service another account.
func TestRemoteAlphaServiceDropinThatSystemdDoesNotUseLeavesTheServiceAlone(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		for name, env := range map[string]string{
			"another user":          "SERVICE_DROPIN_TEST_OTHER_FILE=User=root",
			"no user":               "SERVICE_DROPIN_TEST_OTHER_FILE=User=",
			"a longer user":         "SERVICE_DROPIN_TEST_OTHER_FILE=User=" + helper.service + "2",
			"another group":         "SERVICE_DROPIN_TEST_OTHER_FILE=Group=root",
			"systemd does not tell": "SERVICE_DROPIN_TEST_FAIL=show " + helper.service + ".service -p User -p Group -p UMask",
		} {
			t.Run(name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				output, err := h.main(t, env)
				unit := helper.service + ".service"
				if want := "systemd does not take the account of " + unit + " from " + h.dropin + ", find the file that overrides it with: systemctl cat " + unit + ", then run this tool again; " + unit + " was not restarted\n"; err == nil || output != want {
					t.Errorf("the helper ended with %v and said %q; want a failure that says %q", err, output, want)
				}
				h.requireSystemctl(t, "daemon-reload, -rw-r--r--\n"+helper.dropin)
			})
		}
	}
}

// The service runs with the account that its files have by then, so another
// umask does not keep the helper from the restart. The helper reports it.
func TestRemoteAlphaServiceWithAnotherUmaskFails(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		t.Run(helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			output, err := h.main(t, "SERVICE_DROPIN_TEST_OTHER_FILE=UMask=0022")
			h.requireSystemctl(t, h.restarted()...)
			if !strings.Contains(helper.dropin, "UMask=") {
				if err != nil {
					t.Errorf("the drop-in sets no umask, and the helper failed: %v\n%s", err, output)
				}
				return
			}
			unit := helper.service + ".service"
			want := "systemd does not take the umask of " + unit + " from " + h.dropin + ", find the file that overrides it with: systemctl cat " + unit + "\n"
			if err == nil || !strings.HasPrefix(output, want) || !strings.Contains(output, " hardening finished with validation failures; see ") {
				t.Errorf("the helper ended with %v and said %q; want a failure that starts with %q", err, output, want)
			}
		})
	}
}

// serviceDropinFolders are what a drop-in folder and its entries can be. The
// entry "." is the folder itself. A refused one is named in the failure.
var serviceDropinFolders = []struct {
	name, entry string
	mode        os.FileMode
	link        string
	refused     bool
}{
	{name: "the tool's own drop-in", entry: "10-account.conf", mode: 0o644},
	{name: "a file that root wrote", entry: "50-other.conf", mode: 0o644},
	{name: "a file that only root reads", entry: "50-other.conf", mode: 0o600},
	{name: "a file further down, which systemd does not read", entry: "50-other/60-other.conf", mode: 0o666},
	{name: "the tool's own drop-in, which everyone can write", entry: "10-account.conf", mode: 0o646, refused: true},
	{name: "the tool's own drop-in, which a group can write", entry: "10-account.conf", mode: 0o664, refused: true},
	{name: "a link at the tool's own drop-in", entry: "10-account.conf", link: "a file", refused: true},
	{name: "a file that everyone can write", entry: "50-other.conf", mode: 0o646, refused: true},
	{name: "a file that a group can write", entry: "50-other.conf", mode: 0o664, refused: true},
	{name: "a file with another ending that everyone can write", entry: "50-other.conf.old", mode: 0o646, refused: true},
	{name: "a link", entry: "50-other.conf", link: "a file", refused: true},
	{name: "a link to nothing", entry: "50-other.conf", link: "nothing", refused: true},
	{name: "a folder that everyone can write", entry: "50-other.conf", mode: os.ModeDir | 0o777, refused: true},
	{name: "a file of another account", entry: "90-foreign.conf", mode: 0o644, refused: true},
	{name: "a hidden file of another account", entry: ".90-foreign.conf", mode: 0o644, refused: true},
	{name: "the folder, which everyone can write", entry: ".", mode: os.ModeDir | 0o757, refused: true},
	{name: "the folder, which a group can write", entry: ".", mode: os.ModeDir | 0o775, refused: true},
	{name: "a folder of another account", entry: ".", mode: os.ModeDir | 0o755, refused: true},
	{name: "a link at the folder", entry: ".", link: "a folder", refused: true},
	{name: "a link to nothing at the folder", entry: ".", link: "nothing", refused: true},
}

// serviceDropinRefusal is what a tool says about the path. By a drop-in with
// Vault's account the migration knows a Vault that ran as vault, so it does not
// say to remove one.
func serviceDropinRefusal(path string, folder, keep bool) string {
	text := unitFileWord(path) + " is a link, belongs to another account than root, or can be written by others, and systemd runs what "
	switch {
	case folder:
		return text + "the files in it say as root; read them, then make it a folder of root's that only root can write, and run this tool again"
	case keep:
		return text + "it says as root; read it, then replace it with a new file of root's that says only what you want, and run this tool again"
	default:
		return text + "it says as root; read it, then replace it with a new file of root's that says only what you want, or remove it, and run this tool again"
	}
}

// serviceDropinFolderUnreadable makes a folder of drop-ins one that the disk
// does not give.
const serviceDropinFolderUnreadable = `def listdir(path, real=os.listdir):
    if str(path).endswith(".service.d"):
        raise OSError(5, "Input/output error", path)
    return real(path)
os.listdir = listdir`

// makeServiceDropinFolder makes the folder with the entry and returns the
// entry's path.
func makeServiceDropinFolder(t *testing.T, folder, entry string, mode os.FileMode, link string) string {
	t.Helper()
	path, target := filepath.Join(folder, entry), folder+"-target"
	parent := filepath.Dir(path)
	if path == folder {
		parent = folder
		if link != "" {
			parent = target
		}
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	var err error
	switch {
	case link == "a file":
		if err = os.WriteFile(target, []byte("another file\n"), 0o600); err == nil {
			err = os.Symlink(target, path)
		}
	case link == "a folder":
		err = os.Symlink(target, path)
	case link == "nothing":
		err = os.Symlink("/nonexistent/other", path)
	case mode.IsDir():
		if path != folder {
			err = os.Mkdir(path, 0o700)
		}
		if err == nil {
			err = os.Chmod(path, mode.Perm())
		}
	default:
		if err = os.WriteFile(path, []byte("[Service]\nExecStartPre=+/bin/false\n"), 0o600); err == nil {
			err = os.Chmod(path, mode)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// serviceDropinOwnFolderOnly leaves the tool's own folder the only one that it
// has to look into.
const serviceDropinOwnFolderOnly = "SERVICE_DROPIN_TEST_UNIT_PATH=/nonexistent/units"

// systemd runs what the files in the folder say as root, so a helper changes
// nothing while somebody else can have written one.
func TestRemoteAlphaServiceDropinFolderIsRootsAlone(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		for _, tc := range serviceDropinFolders {
			t.Run(tc.name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				path := makeServiceDropinFolder(t, h.folder, tc.entry, tc.mode, tc.link)
				if strings.Contains(tc.name, "of another account") {
					newVaultStorageOwners(t, h.bin).giveToOther(t, path)
				}
				before := folderTree(t, filepath.Dir(h.folder))

				output, err := h.main(t, serviceDropinOwnFolderOnly)
				if !tc.refused {
					if err != nil {
						t.Errorf("the helper failed: %v\n%s", err, output)
					}
					h.requireSystemctl(t, h.restarted()...)
					return
				}
				h.requireRefusal(t, before, output, err, serviceDropinRefusal(path, tc.entry == ".", false))
			})
		}
		t.Run("two files that a group can write, "+helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			first := makeServiceDropinFolder(t, h.folder, "50-other.conf", 0o664, "")
			makeServiceDropinFolder(t, h.folder, "60-other.conf", 0o664, "")
			before := folderTree(t, filepath.Dir(h.folder))
			output, err := h.main(t)
			h.requireRefusal(t, before, output, err, serviceDropinRefusal(first, false, false))
		})
		t.Run("nobody can tell what is in the folder, "+helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			if err := os.Mkdir(h.folder, 0o755); err != nil {
				t.Fatal(err)
			}
			newVaultStorageOwners(t, h.bin, serviceDropinFolderUnreadable)
			before := folderTree(t, filepath.Dir(h.folder))
			output, err := h.main(t)
			h.requireRefusal(t, before, output, err, "cannot look at "+h.folder+": Input/output error")
		})
	}
}

// requireRefusal checks that the helper said what it refuses, and changed
// nothing since before.
func (h *serviceDropinHost) requireRefusal(t *testing.T, before, output string, err error, want string) {
	t.Helper()
	if want += "; " + h.helper.service + ".service was not restarted\n"; err == nil || output != want {
		t.Errorf("the helper ended with %v and said %q; want a failure that says %q", err, output, want)
	}
	h.requireLog(t)
	if after := folderTree(t, filepath.Dir(h.folder)); after != before {
		t.Errorf("the helper changed files, from\n%sto\n%s", before, after)
	}
}

// requireLateRefusal checks that the helper refused what systemd showed only
// after the reload.
func (h *serviceDropinHost) requireLateRefusal(t *testing.T, output string, err error, want string) {
	t.Helper()
	if want += "; " + h.helper.service + ".service was not restarted\n"; err == nil || output != want {
		t.Errorf("the helper ended with %v and said %q; want a failure that says %q", err, output, want)
	}
	h.requireSystemctl(t, "daemon-reload, -rw-r--r--\n"+h.helper.dropin)
}

// serviceOtherDropins are drop-ins of the service in other folders than the
// tool's own.
var serviceOtherDropins = []struct {
	name string
	// files are the drop-ins that systemd shows, and open is what everyone can
	// write.
	files []string
	open  string
	// late says that systemd shows them only after the reload, and gone that
	// they are not there any more.
	late, gone bool
}{
	{name: "files that only root writes", files: []string{"run/x.service.d/50-other.conf", "service.d/50-all.conf"}},
	{name: "a file that everyone can write", files: []string{"run/x.service.d/50-other.conf"}, open: "run/x.service.d/50-other.conf"},
	{name: "another file in the folder that everyone can write", files: []string{"run/x.service.d/50-other.conf"}, open: "run/x.service.d/60-new.conf"},
	{name: "a folder that everyone can write", files: []string{"run/x.service.d/50-other.conf"}, open: "run/x.service.d"},
	{name: "a file in the last folder that everyone can write", files: []string{"run/x.service.d/50-other.conf", "service.d/50-all.conf"}, open: "service.d/50-all.conf"},
	{name: "a file with a blank in its name", files: []string{"run/x.service.d/50 other.conf"}, open: "run/x.service.d/50 other.conf"},
	{name: "a file with a terminal code in its name", files: []string{"run/x.service.d/50-other.conf"}, open: "run/x.service.d/60-\x1b[2K.conf"},
	{name: "a folder with a backslash in its name", files: []string{`run/x\x2dy.service.d/50-other.conf`}, open: `run/x\x2dy.service.d/50-other.conf`},
	{name: "a file that systemd knows only after the reload", files: []string{"run/x.service.d/50-other.conf"}, open: "run/x.service.d/50-other.conf", late: true},
	{name: "files that are gone", files: []string{"run/x.service.d/50-other.conf"}, gone: true},
}

// makeServiceOtherDropins makes the files below root. It returns the list that
// systemd shows, and the path of the open one.
func makeServiceOtherDropins(t *testing.T, root string, files []string, open string, gone bool) (string, string) {
	t.Helper()
	var paths []string
	for _, file := range files {
		path := filepath.Join(root, file)
		paths = append(paths, path)
		if !gone {
			makeServiceDropinFolder(t, filepath.Dir(path), filepath.Base(path), 0o644, "")
		}
	}
	if open == "" {
		return systemctlWords(paths...), ""
	}
	path := filepath.Join(root, open)
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		rootPathChmod(t, 0o757, path)
	} else {
		makeServiceDropinFolder(t, filepath.Dir(path), filepath.Base(path), 0o646, "")
	}
	return systemctlWords(paths...), path
}

// systemd reads drop-ins from more folders, and says which.
func TestRemoteAlphaServiceDropinsElsewhereAreRootsAlone(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		for _, tc := range serviceOtherDropins {
			t.Run(tc.name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				shown, open := makeServiceOtherDropins(t, filepath.Dir(h.folder), tc.files, tc.open, tc.gone)
				before := folderTree(t, filepath.Dir(h.folder))
				env := "SERVICE_DROPIN_TEST_DROPINS="
				if tc.late {
					env = "SERVICE_DROPIN_TEST_DROPINS_AFTER_RELOAD="
				}
				output, err := h.main(t, env+shown)
				want := serviceDropinRefusal(open, filepath.Ext(open) == ".d", false)
				switch {
				case tc.late:
					h.requireLateRefusal(t, output, err, want)
				case tc.open != "":
					h.requireRefusal(t, before, output, err, want)
				default:
					if err != nil {
						t.Errorf("the helper failed: %v\n%s", err, output)
					}
					h.requireSystemctl(t, h.restarted()...)
				}
			})
		}
		for name, call := range map[string]string{
			"systemd does not tell them":           "show " + helper.service + ".service -p Names -p FragmentPath -p DropInPaths",
			"systemd does not tell where it looks": "show -p UnitPath --value",
		} {
			t.Run(name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				before := folderTree(t, filepath.Dir(h.folder))
				output, err := h.main(t, "SERVICE_DROPIN_TEST_FAIL="+call)
				h.requireRefusal(t, before, output, err, "cannot ask systemd for the files of "+helper.service+".service")
			})
		}
	}
}

// serviceEnabledLinks are links in the folder for units that were there before
// the helper enables the service. systemctl disable would remove the first two.
var serviceEnabledLinks = map[string]string{
	"multi-user.target.wants/UNIT":   "../UNIT",
	"UNIT":                           "own-UNIT",
	"other.service.old":              "far.service",
	"far.target.wants/a b\n.service": "/dev/null",
}

// makeServiceEnabledLinks makes the links in the folder where the helper finds
// the unit. It returns them as unitLinks does.
func (h *serviceDropinHost) makeServiceEnabledLinks(t *testing.T) string {
	t.Helper()
	root := filepath.Dir(h.folder)
	unit := h.helper.service + ".service"
	if err := os.Rename(filepath.Join(root, unit), filepath.Join(root, "own-"+unit)); err != nil {
		t.Fatal(err)
	}
	for name, target := range serviceEnabledLinks {
		path := filepath.Join(root, strings.ReplaceAll(name, "UNIT", unit))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.Symlink(strings.ReplaceAll(target, "UNIT", unit), path)); err != nil {
			t.Fatal(err)
		}
	}
	return h.unitLinks(t)
}

// unitLinks lists the links in the folder for units and further down.
func (h *serviceDropinHost) unitLinks(t *testing.T) string {
	t.Helper()
	var links strings.Builder
	for _, line := range strings.SplitAfter(folderTree(t, filepath.Dir(h.folder)), "\n") {
		if strings.Contains(line, " Lrwx") {
			links.WriteString(line)
		}
	}
	return links.String()
}

// serviceNewNames are commands of a systemctl that gives the unit two names and
// a place in a target.
const serviceNewNames = `ln -s "$3" "$units/other.service"
ln -s ./other.service "$units/third.service"
mkdir -p "$units/new.target.wants"
ln -s "../$3" "$units/new.target.wants/$3"
`

// systemctl enable can give the service another name, and with it more files
// that systemd takes for it. What the helper checked before counts for those
// too.
func TestRemoteAlphaServiceIsCheckedAgainOnceItIsEnabled(t *testing.T) {
	quote := func(unit string) string { return unit }
	for _, tc := range []struct {
		name string
		// enable is for SERVICE_DROPIN_TEST_ENABLE, after serviceNewNames.
		// enabled is for SERVICE_DROPIN_TEST_ENABLED, and is what systemd tells
		// only when it has loaded the new names.
		enable, enabled string
		// arsOnly says that only ARS's helper checks this.
		arsOnly bool
		// want is what the helper refuses, and empty when all is well.
		want func(h *serviceDropinHost) string
	}{
		{name: "nothing more", enable: "mkdir -m 755 \"$units/other.service.d\"\n"},
		{
			name: "a folder of drop-ins that others can write", enable: "mkdir -m 777 \"$units/other.service.d\"\n",
			want: func(h *serviceDropinHost) string {
				return serviceDropinRefusal(filepath.Join(filepath.Dir(h.folder), "other.service.d"), true, false)
			},
		},
		{
			name: "a folder of drop-ins by the name of a name", enable: "mkdir -m 777 \"$units/third.service.d\"\n",
			want: func(h *serviceDropinHost) string {
				return serviceDropinRefusal(filepath.Join(filepath.Dir(h.folder), "third.service.d"), true, false)
			},
		},
		{
			name: "another account", enabled: "SERVICE_DROPIN_TEST_OTHER_FILE=User=root",
			want: func(h *serviceDropinHost) string {
				unit := h.helper.service + ".service"
				return "systemd does not take the account of " + unit + " from " + h.dropin + ", find the file that overrides it with: systemctl cat " + unit + ", then run this tool again"
			},
		},
		{
			name: "a unit that stops with ARS", enabled: "SERVICE_DROPIN_TEST_BOUND_BY=a-active.service", arsOnly: true,
			want: func(*serviceDropinHost) string {
				return serviceBoundRefusal("ars", []string{"a-active.service"}, quote)
			},
		},
		{
			name: "a unit that would start ARS", enabled: "SERVICE_DROPIN_TEST_NEEDING='a-active.service always 100ms'", arsOnly: true,
			want: func(*serviceDropinHost) string {
				return serviceRestartingRefusal("ars", [][2]string{{"a-active.service", "100ms"}}, quote)
			},
		},
	} {
		for _, helper := range serviceDropinHelpers {
			if tc.arsOnly && helper.service != "ars" {
				continue
			}
			for _, fails := range []string{"", "enable"} {
				t.Run(fmt.Sprintf("%s, %s, enable fails %t", tc.name, helper.service, fails != ""), func(t *testing.T) {
					h := newServiceDropinHost(t, helper)
					before := h.makeServiceEnabledLinks(t)
					output, err := h.main(t, "SERVICE_DROPIN_TEST_ENABLE="+serviceNewNames+tc.enable, "SERVICE_DROPIN_TEST_ENABLED="+tc.enabled, "SERVICE_DROPIN_TEST_FAIL="+fails)
					if tc.want == nil {
						if (err == nil) != (fails == "") {
							t.Errorf("the helper ended with %v:\n%s", err, output)
						}
						h.requireSystemctl(t, h.restarted()...)
						if got := h.unitLinks(t); strings.Count(got, "\n") != strings.Count(before, "\n")+3 {
							t.Errorf("the links are\n%swant three more than\n%s", got, before)
						}
						return
					}
					h.requireEnableTakenBack(t, before, output, err, tc.want(h), tc.enabled != "")
				})
			}
		}
	}

	// A signal goes to the helper and to what it runs, as from a terminal.
	for _, helper := range serviceDropinHelpers {
		for _, signal := range []string{"HUP", "INT", "TERM"} {
			t.Run("a signal while the service is enabled, "+signal+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				before := h.makeServiceEnabledLinks(t)
				output, err := h.main(t, "SERVICE_DROPIN_TEST_ENABLE="+serviceNewNames+"mkdir -m 777 \"$units/other.service.d\"\nsleep 0.2\nkill -"+signal+" $PPID $$")
				h.requireEnableTakenBack(t, before, output, err, serviceDropinRefusal(filepath.Join(filepath.Dir(h.folder), "other.service.d"), true, false), false)
			})
		}
	}
}

// serviceUnitLinkSteps are the functions of a helper that list the links and
// take systemctl enable back.
func serviceUnitLinkSteps(t *testing.T, service string) string {
	t.Helper()
	const start, end = "\nremote_alpha_unit_links() {\n", "\n  return \"${status}\"\n}\n"
	_, text, found := strings.Cut(mustRead(t, "scripts/internal/remote_alpha_harden_"+service+"_service.sh"), start)
	text, _, ends := strings.Cut(text, end)
	if !found || !ends || !strings.Contains(text, "\nremote_alpha_remove_new_unit_links() {\n") {
		t.Fatalf("the helper of %s does not have the steps", service)
	}
	return start + text + end
}

// Only links are new after systemctl enable, in the folder itself or in a
// folder in it.
func TestRemoteAlphaServiceNewUnitLinksAloneAreRemoved(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	writeExecutable(t, bin, "systemctl", "#!/bin/sh\necho \"$*\"\n")
	real := filepath.Join(root, "real")
	older := []string{"a.service", "a.service.old", "a b.service", "a[b]*.service", "line\nbreak.service", "x.target.wants/a.service", "x.target.wants/b.service.old"}
	newer := []string{"b.service", "a.servic", "service", "break.service", "ab.service", "new\nline.service", "x.target.wants/b.service", "y.target.wants/a.service", "-x.service"}
	const deeper = "x.target.wants/deep/new.service"
	link := func(name string) {
		path := filepath.Join(real, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.Symlink("/dev/null", path)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range older {
		link(name)
	}
	// The folder can be a link itself.
	folder := filepath.Join(root, "units")
	if err := os.Symlink(real, folder); err != nil {
		t.Fatal(err)
	}
	run := func(command string) string {
		cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\n"+serviceUnitLinkSteps(t, "ags")+command, "bash", folder, filepath.Join(root, "list"))
		cmd.Dir = root
		cmd.Env = envWithPath(bin)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", command, err, output)
		}
		return string(output)
	}
	run(`remote_alpha_unit_links "$1" >"$2"`)
	if err := errors.Join(os.MkdirAll(filepath.Join(real, "y.target.wants"), 0o755), os.WriteFile(filepath.Join(real, "new.service"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	link(deeper)
	before := folderTree(t, root)
	for _, name := range newer {
		link(name)
	}
	if got := run(`remote_alpha_remove_new_unit_links "$1" "$2"`); got != "daemon-reload\n" {
		t.Errorf("the step says %q, want one daemon-reload", got)
	}
	if err := os.Remove(filepath.Join(root, "list.now")); err != nil {
		t.Error(err)
	}
	if after := folderTree(t, root); after != before {
		t.Errorf("the step left\n%swant\n%s", after, before)
	}
}

func TestRemoteAlphaServiceUnitLinkStepsAreTheSameInEachHelper(t *testing.T) {
	want := serviceUnitLinkSteps(t, "ags")
	for _, service := range []string{"ars", "egs"} {
		if serviceUnitLinkSteps(t, service) != want {
			t.Errorf("the steps that take systemctl enable back differ between the helpers of %s and ags; they are staged to the host on their own, so change both", service)
		}
	}
}

// requireEnableTakenBack checks that the helper refused what came with enable,
// that systemd had loaded it before only when loaded says so, and that the links
// are those from before enable.
func (h *serviceDropinHost) requireEnableTakenBack(t *testing.T, before, output string, err error, want string, loaded bool) {
	t.Helper()
	unit, dropin := h.helper.service+".service", ", -rw-r--r--\n"+h.helper.dropin
	if want += "; " + unit + " was not restarted\nthat is new since systemctl enable did what [Install] in " + unit + " says; what it changed was taken back\n"; err == nil || output != want {
		t.Errorf("the helper ended with %v and said %q; want a failure that says %q", err, output, want)
	}
	calls := []string{"daemon-reload" + dropin, "enable --no-reload " + unit + dropin, "daemon-reload" + dropin}
	if loaded {
		calls = append(calls, "daemon-reload"+dropin)
	}
	h.requireSystemctl(t, calls...)
	if after := h.unitLinks(t); after != before {
		t.Errorf("the links are\n%swant\n%s", after, before)
	}
}

// The helper says so when it cannot take enable back, and starts nothing.
func TestRemoteAlphaServiceEnableThatIsNotTakenBackIsNamed(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		unit, dropin := helper.service+".service", ", -rw-r--r--\n"+helper.dropin
		for name, tc := range map[string]struct {
			// command fails as the shell condition says, and refused is what
			// the helper refuses then, without it a folder of drop-ins.
			command, when, refused string
			// left are the names of enable that stay, and reloads says that
			// systemd is told of what went.
			left    []string
			reloads bool
		}{
			"a link stays":                {command: "rm", when: `[ "${2##*/}" = other.service ]`, left: []string{"other.service"}, reloads: true},
			"systemd does not reload":     {command: "systemctl", when: `[ "$1" = daemon-reload ] && [ -e UNITS/enabled ] && [ ! -L UNITS/other.service ]`},
			"systemd never reloads again": {command: "systemctl", when: `[ "$1" = daemon-reload ] && [ -e UNITS/enabled ]`, refused: "systemctl: no\nsystemd cannot load " + helper.service + ".service.d/10-account.conf"},
			"the links are not told":      {command: "find", when: `[ "$3" = 2 ] && [ -e UNITS/enabled ]`, left: []string{"other.service", "third.service", "new.target.wants/" + unit}},
		} {
			t.Run(name+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				before := h.makeServiceEnabledLinks(t)
				root := filepath.Dir(h.folder)
				real := filepath.Join(h.bin, "systemctl")
				if tc.command == "systemctl" {
					real = filepath.Join(root, "systemctl-stand-in")
					if err := os.Rename(filepath.Join(h.bin, "systemctl"), real); err != nil {
						t.Fatal(err)
					}
				} else if found, err := exec.LookPath(tc.command); err != nil {
					t.Fatal(err)
				} else {
					real = found
				}
				writeExecutable(t, h.bin, tc.command, fmt.Sprintf("#!/bin/sh\nif %s; then\n  echo '%s: no' >&2\n  exit 1\nfi\nexec %q \"$@\"\n", strings.ReplaceAll(tc.when, "UNITS", root), tc.command, real))

				enable, refused := serviceNewNames, strings.Replace(tc.refused, "load ", "load "+root+"/", 1)
				if refused == "" {
					enable += "mkdir -m 777 \"$units/other.service.d\"\n"
					refused = serviceDropinRefusal(filepath.Join(root, "other.service.d"), true, false)
				}
				output, err := h.main(t, "SERVICE_DROPIN_TEST_ENABLE="+enable)
				want := refused + "; " + unit + " was not restarted\n" + tc.command + ": no\n" +
					"that is new since systemctl enable did what [Install] in " + unit + " says, and what it changed cannot be taken back; do what the line above says before " + unit + " starts again\n"
				if err == nil || output != want {
					t.Errorf("the helper ended with %v and said %q; want a failure that says %q", err, output, want)
				}
				calls := []string{"daemon-reload" + dropin, "enable --no-reload " + unit + dropin}
				if tc.reloads {
					calls = append(calls, "daemon-reload"+dropin)
				}
				h.requireSystemctl(t, calls...)
				for _, name := range tc.left {
					if err := os.Remove(filepath.Join(root, name)); err != nil {
						t.Errorf("the helper removed what it cannot see or remove: %v", err)
					}
				}
				if after := h.unitLinks(t); after != before {
					t.Errorf("the links are, without %q,\n%swant\n%s", tc.left, after, before)
				}
			})
		}
		// Then it could not take enable back.
		t.Run("the links before enable are not told, "+helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			writeExecutable(t, h.bin, "find", "#!/bin/sh\necho 'find: no' >&2\nexit 1\n")
			output, err := h.main(t)
			if want := "find: no\ncannot list the links in " + filepath.Dir(h.folder) + "; " + unit + " was not restarted\n"; err == nil || output != want {
				t.Errorf("the helper ended with %v and said %q; want a failure that says %q", err, output, want)
			}
			h.requireSystemctl(t, "daemon-reload"+dropin)
		})
	}
}

// folderTree lists what is under the folder, with each file's mode, size and
// target, except the helper's empty output.
func folderTree(t *testing.T, folder string) string {
	t.Helper()
	var tree strings.Builder
	if err := filepath.Walk(folder, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if path == folder || filepath.Base(path) == "stdout" {
			return nil
		}
		target, _ := os.Readlink(path)
		size := info.Size()
		if info.IsDir() {
			size = 0
		}
		fmt.Fprintln(&tree, path, info.Mode(), size, target)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return tree.String()
}

// serviceBoundUnits are the units that systemd stops with a service that is
// stopped alone. The name of each ends with its state.
var serviceBoundUnits = []struct {
	name string
	// boundBy, afterReload and stopTo are what systemd shows. It shows a name
	// with a backslash in quotes, with the backslash doubled.
	boundBy, afterReload, stopTo string
	// running are those that would stay stopped.
	running []string
}{
	{name: "no unit"},
	{name: "a running unit", boundBy: "a-active.service", running: []string{"a-active.service"}},
	{name: "a unit that systemd starts again and again", boundBy: "a-activating.service", running: []string{"a-activating.service"}},
	{name: "units that do not run", boundBy: "a-inactive.service b-failed.service"},
	{name: "several units", boundBy: "a-active.service b-inactive.service c-active.timer", stopTo: "d-active.service e-failed.service", running: []string{"a-active.service", "c-active.timer", "d-active.service"}},
	{name: "a unit that the service passes its stop on to", stopTo: "a-active.service", running: []string{"a-active.service"}},
	{name: "a unit whose state systemd does not tell", boundBy: "a-.service", running: []string{"a-.service"}},
	{name: "a unit with a backslash in its name", boundBy: `"srv\\x2da-active.mount"`, running: []string{`srv\x2da-active.mount`}},
	{name: "a unit that systemd knows only after the reload", afterReload: "a-active.service", running: []string{"a-active.service"}},
}

// serviceBoundRefusal is what a tool says about the units. quote quotes a name
// for the shell.
func serviceBoundRefusal(service string, units []string, quote func(string) string) string {
	command := "systemctl stop"
	for _, unit := range units {
		command += " " + quote(unit)
	}
	return "systemd stops these units with " + service + ".service and does not start them again with it: " + strings.Join(units, " ") +
		"; stop them with: " + command + "; run this tool again; then start them and what stopped with them"
}

func TestRemoteAlphaARSHardeningRefusesWhileAUnitIsBoundToARS(t *testing.T) {
	helper := serviceDropinHelpers[0]
	quote := func(unit string) string { return strings.ReplaceAll(unit, `\`, `\\`) }
	for _, tc := range serviceBoundUnits {
		t.Run(tc.name, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			before := folderTree(t, filepath.Dir(h.folder))
			output, err := h.main(t, "SERVICE_DROPIN_TEST_BOUND_BY="+tc.boundBy, "SERVICE_DROPIN_TEST_BOUND_BY_AFTER_RELOAD="+tc.afterReload, "SERVICE_DROPIN_TEST_PROPAGATES_STOP_TO="+tc.stopTo)
			if tc.running == nil {
				if err != nil {
					t.Errorf("the helper failed: %v\n%s", err, output)
				}
				h.requireSystemctl(t, h.restarted()...)
				return
			}
			want := serviceBoundRefusal("ars", tc.running, quote)
			if tc.afterReload != "" {
				h.requireLateRefusal(t, output, err, want)
				return
			}
			h.requireRefusal(t, before, output, err, want)
		})
	}

	t.Run("systemd does not tell the units", func(t *testing.T) {
		h := newServiceDropinHost(t, helper)
		before := folderTree(t, filepath.Dir(h.folder))
		output, err := h.main(t, "SERVICE_DROPIN_TEST_FAIL=show ars.service -p BoundBy -p PropagatesStopTo --value")
		h.requireRefusal(t, before, output, err, "cannot ask systemd which units stop with ars.service")
	})
}

// serviceRestartingUnits are units that need a service that is stopped alone.
// One that systemd starts again within a second starts the service with it.
var serviceRestartingUnits = []struct {
	name string
	// needing and afterReload are lines for serviceOtherUnits.
	needing, afterReload string
	// quick are the units to stop, each with its delay.
	quick [][2]string
}{
	{name: "a unit that systemd restarts", needing: "a-active.service on-failure 100ms", quick: [][2]string{{"a-active.service", "100ms"}}},
	{name: "a unit that systemd restarts without a delay", needing: "a-active.service always 0", quick: [][2]string{{"a-active.service", "0"}}},
	{name: "a unit that systemd restarts after microseconds", needing: "a-active.service always 500us", quick: [][2]string{{"a-active.service", "500us"}}},
	{name: "a unit that systemd restarts after a broken number", needing: "a-active.service always 2.500ms", quick: [][2]string{{"a-active.service", "2.500ms"}}},
	{name: "a unit that systemd is about to restart", needing: "a-activating.service on-failure 100ms", quick: [][2]string{{"a-activating.service", "100ms"}}},
	{name: "a unit that systemd restarts after a second", needing: "a-active.service always 1s"},
	{name: "a unit that systemd restarts later", needing: "a-active.service always 1.500000s\nb-active.service always 1min 100ms\nc-active.service always infinity"},
	{name: "a unit that systemd does not restart", needing: "a-active.service no 100ms"},
	{name: "a unit that systemd cannot restart", needing: "a-active.target"},
	{name: "units that do not run", needing: "a-inactive.service always 100ms\nb-failed.service always 100ms"},
	{
		name:    "several units",
		needing: "a-active.service always 5s\nb-active.service always 100ms\nc-active.target\nd-active.service on-failure 0\ne-active.service no 100ms",
		quick:   [][2]string{{"b-active.service", "100ms"}, {"d-active.service", "0"}},
	},
	{name: "a unit with a backslash in its name", needing: `app\x2da-active.service always 100ms`, quick: [][2]string{{`app\x2da-active.service`, "100ms"}}},
	{name: "a unit that systemd knows only after the reload", afterReload: "a-active.service always 100ms", quick: [][2]string{{"a-active.service", "100ms"}}},
}

// serviceRestartingRefusal is what a tool says about the units. quote quotes a
// name for the shell.
func serviceRestartingRefusal(service string, units [][2]string, quote func(string) string) string {
	text, command := "systemd restarts these units at once when they end, and starts "+service+".service with them:", "systemctl stop"
	for _, unit := range units {
		text += " " + unit[0] + " (RestartSec=" + unit[1] + ")"
		command += " " + quote(unit[0])
	}
	return text + "; stop them with: " + command + "; run this tool again; then start them and what stopped with them"
}

func TestRemoteAlphaARSHardeningRefusesWhileAUnitWouldStartARS(t *testing.T) {
	helper := serviceDropinHelpers[0]
	for _, tc := range serviceRestartingUnits {
		t.Run(tc.name, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			before := folderTree(t, filepath.Dir(h.folder))
			output, err := h.main(t, "SERVICE_DROPIN_TEST_NEEDING="+tc.needing, "SERVICE_DROPIN_TEST_NEEDING_AFTER_RELOAD="+tc.afterReload)
			want := serviceRestartingRefusal("ars", tc.quick, func(unit string) string { return strings.ReplaceAll(unit, `\`, `\\`) })
			switch {
			case tc.quick == nil:
				if err != nil {
					t.Errorf("the helper failed: %v\n%s", err, output)
				}
				h.requireSystemctl(t, h.restarted()...)
			case tc.afterReload != "":
				h.requireLateRefusal(t, output, err, want)
			default:
				h.requireRefusal(t, before, output, err, want)
			}
		})
	}
	for name, tc := range map[string]struct{ call, want string }{
		"systemd does not tell the units":   {"list-dependencies", "cannot ask systemd which units need ars.service"},
		"systemd does not tell their delay": {"show a-active.service -p ActiveState -p Restart -p RestartUSec", "cannot ask systemd when it restarts a-active.service"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			before := folderTree(t, filepath.Dir(h.folder))
			output, err := h.main(t, "SERVICE_DROPIN_TEST_NEEDING=a-active.service no 100ms", "SERVICE_DROPIN_TEST_FAIL="+tc.call)
			h.requireRefusal(t, before, output, err, tc.want)
		})
	}
}

// Only ARS keeps files. It writes them as its old account until it ends, so
// they change hands while it is stopped, and it is started whatever happens.
func TestRemoteAlphaARSStateChangesHandsWhileARSIsStopped(t *testing.T) {
	helper := serviceDropinHelpers[0]
	for _, tc := range []struct {
		name, env string
		ok        bool
		// says is in the output.
		says string
	}{
		{name: "all is well", ok: true},
		{
			name: "ARS does not stop", env: "SERVICE_DROPIN_TEST_FAIL=stop",
			says: "cannot stop ars.service; if a unit that needs it started it again, stop that unit and run this tool again\n",
		},
		{name: "systemd does not forget the starts before", env: "SERVICE_DROPIN_TEST_FAIL=reset-failed", ok: true},
		{name: "ARS does not start", env: "SERVICE_DROPIN_TEST_FAIL=restart"},
		{name: "its state is refused", env: "SERVICE_DROPIN_TEST_FAIL_STATE=2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			output, err := h.main(t, tc.env)
			h.requireSystemctl(t, h.restarted()...)
			if (err == nil) != tc.ok || !strings.Contains(output, tc.says) || !tc.ok && !strings.Contains(output, "ARS hardening finished with validation failures; see ") {
				t.Errorf("the helper ended with %v and said %q", err, output)
			}
		})
	}

	// A signal goes to the helper and to what it runs, as from a terminal, and
	// the helper stays for the restart. After that, a signal ends it. The signal
	// comes when the shell waits for its command: bash 5.2 hangs on a SIGINT that
	// comes in the instant in which it starts to wait.
	for _, signal := range []string{"HUP", "INT", "TERM"} {
		t.Run("a signal while ARS is stopped, "+signal, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			real := filepath.Join(h.bin, "systemctl-stand-in")
			if err := os.Rename(filepath.Join(h.bin, "systemctl"), real); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, h.bin, "systemctl", fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = stop ]; then sleep 0.2; kill -%s $PPID $$; fi\nexec %q \"$@\"\n", signal, real))
			if output, err := h.main(t); err != nil {
				t.Errorf("the helper failed: %v\n%s", err, output)
			}
			h.requireSystemctl(t, h.restarted()...)
		})
		for _, helper := range serviceDropinHelpers {
			t.Run("a signal after the service is started, "+signal+", "+helper.service, func(t *testing.T) {
				h := newServiceDropinHost(t, helper)
				output, err := h.main(t, "SERVICE_DROPIN_TEST_PROBE_SIGNAL="+signal)
				if err == nil || strings.Contains(output, " hardening finished ") {
					t.Errorf("the helper went on after the signal: %v\n%s", err, output)
				}
				h.requireSystemctl(t, h.restarted()...)
			})
		}
	}
}

// A run that stops early must not leave the summary of an earlier one, which
// says that all is well.
func TestRemoteAlphaServiceDropinFailureLeavesNoOlderSummary(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		t.Run(helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			summary := filepath.Join(filepath.Dir(h.folder), "summary.json")
			if err := os.WriteFile(summary, []byte(`{"schema_version": "execution-substrate.remote-alpha.`+helper.service+`-service-hardening-summary.v0", "status": "pass"}`), 0o644); err != nil {
				t.Fatal(err)
			}
			output, err := h.main(t, "SERVICE_DROPIN_TEST_FAIL=daemon-reload")
			h.requireSystemctl(t, "daemon-reload, -rw-r--r--\n"+helper.dropin)
			if err == nil {
				t.Fatalf("the helper went on without its drop-in:\n%s", output)
			}
			if _, err := os.Lstat(summary); !os.IsNotExist(err) {
				t.Errorf("the older summary is still there: %v", err)
			}
		})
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
				h.requireSystemctl(t, h.restarted()...)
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
						if err := os.Chmod(h.folder, 0o700); err != nil {
							t.Fatal(err)
						}
					}
					if output, err := h.main(t, "SERVICE_DROPIN_TEST_UMASK="+umask); err != nil {
						t.Fatalf("the helper failed: %v\n%s", err, output)
					}
					// A step of the tool made this one with the umask that it has.
					other := map[string]os.FileMode{"000": 0o644, "022": 0o644, "077": 0o600}[umask]
					for path, want := range map[string]os.FileMode{h.folder: os.ModeDir | 0o755, h.dropin: 0o644, filepath.Join(filepath.Dir(h.folder), "first-change"): other} {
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
		notUsed     = "systemd does not take the account of vault.service from %[2]s, find the file that overrides it with: systemctl cat vault.service, then run this tool again; vault.service was not restarted"
		process     = "the main process of vault.service runs as %s, not as vault:vault; read its unit with: systemctl cat vault.service"
	)
	restart := []string{"systemctl daemon-reload", "systemctl stop --job-mode=ignore-dependencies vault.service", "systemctl reset-failed vault.service", "systemctl restart vault.service"}
	// systemd loads what was there before.
	undone := []string{"systemctl daemon-reload", "systemctl daemon-reload"}
	none := func(*testing.T, string, vaultServiceUserMigrationFixture) {}
	systemctlFails := func(when string) func(*testing.T, string, vaultServiceUserMigrationFixture) {
		return func(t *testing.T, bin string, _ vaultServiceUserMigrationFixture) {
			vaultSystemctlFirst(t, bin, "if "+when+"; then\n  echo 'systemctl: no' >&2\n  exit 1\nfi")
		}
	}
	noDropin := func(t *testing.T, _ string, fixture vaultServiceUserMigrationFixture) {
		if err := os.RemoveAll(fixture.ServiceDropInDir); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, bin string, fixture vaultServiceUserMigrationFixture)
		// want is in the summary's result after a failure, with the drop-in's
		// folder for %[1]s and its path for %[2]s.
		want string
		// content is the drop-in's at the end, and empty without a drop-in.
		content string
		env     string
		// calls are the systemctl calls, without those that fail.
		calls []string
	}{
		{name: "an older drop-in", content: dropin, calls: restart, prepare: none},
		{name: "no drop-in", content: dropin, calls: restart, prepare: noDropin},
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
			name: "the folder is not synced", content: old, calls: undone[:1],
			want: "%[2]s is written, but its folder cannot be synced to disk: No space left on device; " +
				"undoing %[2]s failed: %[2]s is written, but its folder cannot be synced to disk: No space left on device; vault.service was not restarted",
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
		{name: "another file gives the user", want: notUsed, content: old, env: "REMOTE_ALPHA_TEST_SYSTEMD_USER=root", calls: undone, prepare: none},
		{name: "another file gives the group", want: notUsed, content: old, env: "REMOTE_ALPHA_TEST_SYSTEMD_GROUP=root", calls: undone, prepare: none},
		{
			name: "another file gives the umask", content: dropin, env: "REMOTE_ALPHA_TEST_SYSTEMD_UMASK=0022", calls: restart, prepare: none,
			want: "vault.service runs as vault:vault, but with umask 0022, not 0027; find the file that sets it with: systemctl cat vault.service",
		},
		{name: "a file of the same name hides it", want: notUsed, content: old, env: "REMOTE_ALPHA_TEST_SYSTEMCTL_IGNORE_DROPIN=true", calls: undone, prepare: none},
		{name: "another file gives the user, and there was no drop-in", want: notUsed, env: "REMOTE_ALPHA_TEST_SYSTEMD_USER=root", calls: undone, prepare: noDropin},
		{
			name: "another file gives the user, and the removal of the drop-in is not synced", env: "REMOTE_ALPHA_TEST_SYSTEMD_USER=root", calls: undone,
			want: strings.TrimSuffix(notUsed, "; vault.service was not restarted") + "; undoing %[2]s failed: No space left on device; vault.service was not restarted",
			prepare: func(t *testing.T, bin string, fixture vaultServiceUserMigrationFixture) {
				noDropin(t, bin, fixture)
				serviceFilePython(t, bin, strings.Replace(fmt.Sprintf(serviceDropinFullDisk, "True"), "folder is True", "folder and '10-account.conf' not in os.listdir(fd)", 1))
			},
		},
		{name: "the process is root's", want: fmt.Sprintf(process, "root:root"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=root:root", calls: restart, prepare: none},
		{name: "the process has another group", want: fmt.Sprintf(process, "vault:root"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=vault:root", calls: restart, prepare: none},
		{
			name: "the process is root's, with another umask", want: fmt.Sprintf(process, "root:root"), content: dropin, calls: restart, prepare: none,
			env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=root:root\nREMOTE_ALPHA_TEST_SYSTEMD_UMASK=0022",
		},
		{name: "the process ended", want: fmt.Sprintf(process, "unknown"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=", calls: restart, prepare: none},
		{name: "no process", want: fmt.Sprintf(process, "no account"), content: dropin, env: "REMOTE_ALPHA_TEST_VAULT_MAIN_PID=0", calls: restart, prepare: none},
		{name: "systemd does not load it", want: "systemd cannot load %[2]s: systemctl: no; systemd cannot load what was there before %[2]s: systemctl: no; vault.service was not restarted", content: old, prepare: systemctlFails(`[ "$1" = daemon-reload ]`)},
		{name: "systemd does not tell what it uses", want: "systemctl show vault failed; vault.service was not restarted", content: old, calls: undone, prepare: systemctlFails(`[ "$1" = show ] && grep -q daemon-reload "$log"`)},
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
			// Whoever has the old file open keeps the old file.
			opened := filepath.Join(root, "opened")
			if err := os.Link(fixture.ServiceDropInPath, opened); err != nil {
				t.Fatal(err)
			}
			tc.prepare(t, bin, fixture)

			output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(bin, append(strings.Split(tc.env, "\n"), "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+log)...), fmt.Sprintf(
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
			if got := mustRead(t, opened); got != old {
				t.Errorf("the old file holds %q now", got)
			}
			if tc.content == "" {
				if _, err := os.Lstat(fixture.ServiceDropInPath); !os.IsNotExist(err) {
					t.Errorf("a drop-in is there: %v", err)
				}
				requireFolderHolds(t, fixture.ServiceDropInDir)
				return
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

// refuses checks that check-only has the blocker, that an apply after it sends
// the caller there, and that an apply after an earlier check-only that saw
// nothing says the same. Neither makes even a backup.
func (f vaultMigrationFixture) refuses(t *testing.T, ready, blocker, want string, env ...string) {
	t.Helper()
	before := folderTree(t, f.ServiceDropInDir)
	if blockers := fmt.Sprint(f.checkOnly(t, env...)["blockers"]); blockers != fmt.Sprint([]any{map[string]any{"name": blocker, "summary": want}}) {
		t.Errorf("check-only has the blockers %s, want %s: %q", blockers, blocker, want)
	}
	for _, tc := range []struct{ preflight, want string }{
		{mustRead(t, f.preflight), "existing preflight artifact " + f.preflight + " did not prove apply readiness; run check-only again and do what its blockers say"},
		{ready, want + "; nothing was changed"},
	} {
		if err := os.WriteFile(f.preflight, []byte(tc.preflight), 0o600); err != nil {
			t.Fatal(err)
		}
		summary, output, err := f.apply(t, env...)
		result := nestedMap(t, summary, "result")
		if err == nil || result["summary"] != tc.want || result["status"] != "preflight_blocked" || summary["apply_performed"] != false {
			t.Errorf("the migration ended with %v and %v; want a refusal that says %q\n%s", err, result, tc.want, output)
		}
	}
	if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
		t.Errorf("systemctl was called with %q", calls)
	}
	if entries, err := os.ReadDir(f.BackupRootDir); err == nil && len(entries) != 0 || err != nil && !os.IsNotExist(err) {
		t.Errorf("there is a backup: %v, %v", entries, err)
	}
	if after := folderTree(t, f.ServiceDropInDir); after != before {
		t.Errorf("the drop-in folder changed from\n%sto\n%s", before, after)
	}
}

// The Vault migration looks through its folder, too, before it reads its own
// drop-in.
func TestRemoteAlphaVaultServiceDropinFolderIsRootsAlone(t *testing.T) {
	for _, tc := range serviceDropinFolders {
		t.Run(tc.name, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			ready := mustRead(t, f.preflight)
			path := makeServiceDropinFolder(t, f.ServiceDropInDir, tc.entry, tc.mode, tc.link)
			if strings.Contains(tc.name, "of another account") {
				newVaultStorageOwners(t, f.fakeBin).giveToOther(t, path)
			}
			if tc.refused {
				f.refuses(t, ready, "unit_files", serviceDropinRefusal(path, tc.entry == ".", true), serviceDropinOwnFolderOnly)
				return
			}
			summary, output, err := f.apply(t, serviceDropinOwnFolderOnly)
			if log, _ := os.ReadFile(f.mutations); err != nil || !strings.Contains(string(log), "systemctl restart vault.service\n") {
				t.Errorf("the migration failed: %v, %v\n%s", err, summary["result"], output)
			}
		})
	}
	t.Run("a file that a group can write, after the tool's own drop-in", func(t *testing.T) {
		f := newVaultMigrationFixture(t)
		f.mustBeReady(t)
		ready := mustRead(t, f.preflight)
		makeServiceDropinFolder(t, f.ServiceDropInDir, "10-account.conf", 0o644, "")
		path := makeServiceDropinFolder(t, f.ServiceDropInDir, "50-other.conf", 0o664, "")
		f.refuses(t, ready, "unit_files", serviceDropinRefusal(path, false, true))
	})
	t.Run("nobody can tell what is in the folder", func(t *testing.T) {
		f := newVaultMigrationFixture(t)
		f.mustBeReady(t)
		ready := mustRead(t, f.preflight)
		if err := os.Mkdir(f.ServiceDropInDir, 0o755); err != nil {
			t.Fatal(err)
		}
		newVaultStorageOwners(t, f.fakeBin, serviceDropinFolderUnreadable)
		f.refuses(t, ready, "unit_files", "cannot look at "+f.ServiceDropInDir+": Input/output error")
	})
}

func TestRemoteAlphaVaultServiceDropinsElsewhereAreRootsAlone(t *testing.T) {
	for _, tc := range serviceOtherDropins {
		t.Run(tc.name, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			shown, open := makeServiceOtherDropins(t, filepath.Dir(f.ServiceDropInDir), tc.files, tc.open, tc.gone)
			env := "SERVICE_DROPIN_TEST_DROPINS="
			if tc.late {
				env = "SERVICE_DROPIN_TEST_DROPINS_AFTER_RELOAD="
			}
			want := ""
			if tc.open != "" {
				want = serviceDropinRefusal(open, filepath.Ext(open) == ".d", true)
			}
			f.passesOrRefuses(t, "unit_files", want, tc.late, env+shown)
		})
	}
	for name, property := range map[string]string{"systemd does not tell them": "DropInPaths", "systemd does not tell where it looks": "UnitPath"} {
		t.Run(name, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			vaultSystemctlFirst(t, f.fakeBin, `case "$*" in *`+property+`*) echo 'systemctl: no' >&2; exit 1 ;; esac`)
			f.passesOrRefuses(t, "unit_files", "cannot ask systemd for the files of vault.service: systemctl: no", false)
		})
	}
}

// passesOrRefuses checks a migration that restarts Vault, or that says what it
// wants: before any change, or late, which is after the reload.
func (f vaultMigrationFixture) passesOrRefuses(t *testing.T, blocker, want string, late bool, env ...string) {
	t.Helper()
	if want != "" && !late {
		if err := os.MkdirAll(f.ServiceDropInDir, 0o755); err != nil {
			t.Fatal(err)
		}
		f.refuses(t, mustRead(t, f.preflight), blocker, want, env...)
		return
	}
	summary, output, err := f.apply(t, env...)
	result, calls := nestedMap(t, summary, "result"), vaultSystemctlCalls(t, f.mutations)
	if want == "" {
		if err != nil || !slices.Equal(calls, []string{"daemon-reload", "stop --job-mode=ignore-dependencies vault.service", "reset-failed vault.service", "restart vault.service"}) {
			t.Errorf("the migration ended with %v and %v, and systemctl was called with %q\n%s", err, result, calls, output)
		}
		return
	}
	if err == nil || result["summary"] != want+"; vault.service was not restarted" || !slices.Equal(calls, []string{"daemon-reload", "daemon-reload"}) {
		t.Errorf("the migration ended with %v and %v, and systemctl was called with %q; want a failure that says %q", err, result, calls, want)
	}
	requireFolderHolds(t, f.ServiceDropInDir)
}

// vaultUnitQuote quotes a unit's name for the shell as the migration does.
func vaultUnitQuote(unit string) string {
	if strings.Contains(unit, `\`) {
		return "'" + unit + "'"
	}
	return unit
}

func TestRemoteAlphaVaultMigrationRefusesWhileAUnitWouldStartVault(t *testing.T) {
	for _, tc := range serviceRestartingUnits {
		t.Run(tc.name, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			want := ""
			if tc.quick != nil {
				want = serviceRestartingRefusal("vault", tc.quick, vaultUnitQuote)
			}
			f.passesOrRefuses(t, "restarting_units", want, tc.afterReload != "", "SERVICE_DROPIN_TEST_NEEDING="+tc.needing, "SERVICE_DROPIN_TEST_NEEDING_AFTER_RELOAD="+tc.afterReload)
		})
	}
	for name, tc := range map[string]struct{ call, want string }{
		"systemd does not tell the units":   {"list-dependencies*", "cannot ask systemd which units need vault.service: systemctl: no"},
		"systemd does not tell their delay": {"*RestartUSec*", "cannot ask systemd when it restarts a-active.service: systemctl: no"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			vaultSystemctlFirst(t, f.fakeBin, `case "$*" in `+tc.call+`) echo 'systemctl: no' >&2; exit 1 ;; esac`)
			f.passesOrRefuses(t, "restarting_units", tc.want, false, "SERVICE_DROPIN_TEST_NEEDING=a-active.service no 100ms")
		})
	}
}

func TestRemoteAlphaVaultMigrationRefusesWhileAUnitIsBoundToVault(t *testing.T) {
	for _, tc := range serviceBoundUnits {
		t.Run(tc.name, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			env := []string{"REMOTE_ALPHA_TEST_VAULT_BOUND_BY=" + tc.boundBy, "REMOTE_ALPHA_TEST_VAULT_BOUND_BY_AFTER_RELOAD=" + tc.afterReload, "REMOTE_ALPHA_TEST_VAULT_PROPAGATES_STOP_TO=" + tc.stopTo}
			want := ""
			if tc.running != nil {
				want = serviceBoundRefusal("vault", tc.running, vaultUnitQuote)
			}
			f.passesOrRefuses(t, "bound_units", want, tc.afterReload != "", env...)
		})
	}

	t.Run("systemd does not tell the units", func(t *testing.T) {
		f := newVaultMigrationFixture(t)
		f.mustBeReady(t)
		vaultSystemctlFirst(t, f.fakeBin, `case "$*" in *BoundBy*) echo 'systemctl: no' >&2; exit 1 ;; esac`)
		f.passesOrRefuses(t, "bound_units", "cannot ask systemd which units stop with vault.service: systemctl: no", false)
	})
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
