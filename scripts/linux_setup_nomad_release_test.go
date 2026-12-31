package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// linuxSetupFunction returns one function of the Linux setup.
func linuxSetupFunction(t *testing.T, name string) string {
	t.Helper()
	text := mustRead(t, repoPath(linuxSetupScript))
	found := regexp.MustCompile(`(?ms)^`+name+`\(\) \{\n.*?^\}\n`).FindAllString(text, -1)
	if len(found) != 1 {
		t.Fatalf("the setup defines %s %d times, want once", name, len(found))
	}
	return found[0]
}

func nomadReleaseBlock(t *testing.T) string {
	t.Helper()
	text := mustRead(t, repoPath(linuxSetupScript))
	start, end := strings.Index(text, "# BEGIN nomad_release "), strings.Index(text, "# END nomad_release\n")
	if start < 0 || end < start || strings.Count(text, "# BEGIN nomad_release ") != 1 || strings.Count(text, "# END nomad_release\n") != 1 {
		t.Fatal("the setup has no one nomad_release block")
	}
	return text[start:end]
}

// The setup installs the Nomad release that CI runs ES against, from the
// same archive, and nothing else installs Nomad.
func TestLinuxSetupInstallsTheNomadThatCITests(t *testing.T) {
	t.Parallel()
	block := nomadReleaseBlock(t)
	workflow := mustRead(t, repoPath(".github/workflows/go.yml"))
	pins := regexp.MustCompile(`fetch https://releases\.hashicorp\.com/nomad/([0-9.]+)/nomad_([0-9.]+)_linux_amd64\.zip nomad\.zip ([0-9a-f]{64})\n`).FindAllStringSubmatch(workflow, -1)
	if len(pins) != 1 || pins[0][1] != pins[0][2] {
		t.Fatalf("go.yml fetches Nomad as %v, want one release", pins)
	}
	for _, want := range []string{
		"\nNOMAD_RELEASE=\"" + pins[0][1] + "\"\n",
		"\n      arch=\"amd64\"\n      sha256=\"" + pins[0][3] + "\"\n",
	} {
		if strings.Count(block, want) != 1 {
			t.Errorf("the setup's nomad_release block lacks %q, CI's pin", want)
		}
	}
	setup := mustRead(t, repoPath(linuxSetupScript))
	for _, line := range regexp.MustCompile(`(?m)^.*apt-get install(?:.*\\\n)*.*$`).FindAllString(setup, -1) {
		if regexp.MustCompile(`\bnomad\b`).MatchString(line) {
			t.Errorf("the setup also installs HashiCorp's package: %s", line)
		}
	}
	// The setup's own steps, in this order.
	at := -1
	for _, step := range []string{"\n  needrestart \\\n  unattended-upgrades \\\n", "\nsudo apt-get install -y vault\n", "\ninstall_nomad_release\n", "\ninstall_nomad_service_config\n", "\ninstall_update_window\n"} {
		next := strings.Index(setup, step)
		if strings.Count(setup, step) != 1 || next < at {
			t.Errorf("the setup does not run %q once, after the step before it", strings.TrimSpace(step))
		}
		at = next
	}
	if clone := strings.Index(setup, `if ! git clone "$REPO_URL" "$CLONE_DIR"; then`); clone < 0 || strings.Index(setup, "\ninstall_update_window\n") < clone {
		t.Error("the update window is not installed from the new clone")
	}
}

// setupHarness runs the setup's functions with sudo and the network standing
// in; what they install lands under root.
func setupHarness(t *testing.T, root, functions, script string, env ...string) (string, error) {
	t.Helper()
	const stubs = `set -euo pipefail
sudo() {
  local args=() arg
  for arg in "$@"; do args+=("${arg/#\/root\//$ROOT/root/}"); done
  if [[ $1 == install ]]; then
    [[ "$2 $3 $4 $5" == "-o root -g root" ]] || { echo "install for another owner: $*" >&2; return 1; }
    install "${args[@]:5}"
  elif [[ $1 == cp ]]; then
    # GNU cp's --no-preserve=all, which macOS lacks, is the default of -R.
    [[ $3 == --no-preserve=all && $4 == -- ]] || return 1
    cp -R "${args[@]:4}"
  else
    "${args[@]}"
  fi
}
systemctl() {
  case "$*" in
    "show nomad.service -p Names -p FragmentPath -p DropInPaths") printf 'Names=nomad.service\nFragmentPath=%s\nDropInPaths=%s\n' "$NOMAD_UNIT_PATH" "$(cat "$ROOT/dropins" 2>/dev/null)" ;;
    "show -p UnitPath --value") echo "${NOMAD_UNIT_PATH%/*} $ROOT/more" ;;
    *) echo "systemctl $*" >>"$ROOT/log"; [[ $* != daemon-reload ]] || eval "${AT_RELOAD:-}" ;;
  esac
}
uname() { [[ $* == -m ]] || return 1; echo "$MACHINE"; }
curl() {
  echo "curl $*" >>"$ROOT/log"
  [[ $* == "--fail --location --proto =https --silent --show-error -o "* ]] || return 1
  [[ ! -e $ROOT/offline ]] || { echo "curl: no route" >&2; return 7; }
  echo zip >"$8"
}
find() {
  # Whoever runs the test stands in for root, NOT_ROOTS is another account's,
  # and the folders above ROOT are root's alone.
  [[ "${*:2:2} ${*:5}" == "-prune -type -user 0 ! -perm -020 ! -perm -002" ]] || return 1
  if [[ $1 != "$ROOT"/* ]]; then echo "$1"; elif [[ $1 != "$ROOT/${NOT_ROOTS:--}" ]]; then command find "${@:1:4}" "${@:7}"; fi
}
sha256sum() { [[ -f $1 ]] || return 1; echo "$DIGEST  $1"; }
unzip() {
  [[ $1 == -q && -f $2 && $3 == nomad && $4 == -d ]] || return 1
  printf '#!/bin/bash\necho "Nomad v%s"\n' "$ARCHIVE_VERSION" >"$5/nomad"
}
`
	cmd := exec.Command("bash", "-c", stubs+functions+script)
	cmd.Dir = root
	cmd.Env = append([]string{"PATH=" + filepath.Join(root, "bin") + ":/usr/bin:/bin", "HOME=" + root, "TMPDIR=" + filepath.Join(root, "tmp"), "LC_ALL=C", "ROOT=" + root}, env...)
	for _, folder := range []string{"bin", "tmp", "root"} {
		if err := os.MkdirAll(filepath.Join(root, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	output, err := cmd.CombinedOutput()
	return string(output), err
}

const (
	nomadAMD64Digest = "073084f7690fdaea756ff1eff8b669b25c3a6c17778f19ae0c47606973ed3f39"
	nomadARM64Digest = "ed7222af2f9b924262a8c4e053688ad9e7a7c82fa9485d6d147261072b3b8d50"
)

func TestLinuxSetupFetchesOnlyThePinnedNomad(t *testing.T) {
	t.Parallel()
	block := nomadReleaseBlock(t)
	for _, test := range []struct {
		name, machine, digest, arch, refusal string
	}{
		{"amd64", "x86_64", nomadAMD64Digest, "amd64", ""},
		{"amd64 by its other name", "amd64", nomadAMD64Digest, "amd64", ""},
		{"arm64", "aarch64", nomadARM64Digest, "arm64", ""},
		{"arm64 by its other name", "arm64", nomadARM64Digest, "arm64", ""},
		{"amd64 gets the arm64 archive", "x86_64", nomadARM64Digest, "amd64", "nomad: the archive of Nomad 2.1.1 for amd64 does not have its pinned SHA-256 " + nomadAMD64Digest},
		{"arm64 gets the amd64 archive", "aarch64", nomadAMD64Digest, "arm64", "nomad: the archive of Nomad 2.1.1 for arm64 does not have its pinned SHA-256 " + nomadARM64Digest},
		{"no digest", "x86_64", "", "amd64", "nomad: the archive of Nomad 2.1.1 for amd64 does not have its pinned SHA-256 " + nomadAMD64Digest},
		{"another machine", "riscv64", nomadAMD64Digest, "", "nomad: no release of Nomad 2.1.1 is pinned for riscv64"},
		{"no network", "x86_64", nomadAMD64Digest, "amd64", "curl: no route"},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if test.name == "no network" {
				if err := os.WriteFile(filepath.Join(root, "offline"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			output, err := setupHarness(t, root, block, `mkdir "$ROOT/out"
if nomad_release_fetch "$ROOT/out"; then echo fetched; else echo refused; fi
`, "MACHINE="+test.machine, "DIGEST="+test.digest, "ARCHIVE_VERSION=2.1.1")
			if err != nil {
				t.Fatalf("%v: %s", err, output)
			}
			log, _ := os.ReadFile(filepath.Join(root, "log"))
			if test.arch != "" && !strings.HasSuffix(string(log), "/out/nomad.zip https://releases.hashicorp.com/nomad/2.1.1/nomad_2.1.1_linux_"+test.arch+".zip\n") {
				t.Fatalf("the setup fetched %s", log)
			}
			_, unpacked := os.Stat(filepath.Join(root, "out", "nomad"))
			if test.refusal == "" {
				if output != "fetched\n" || unpacked != nil {
					t.Fatalf("%s %v", output, unpacked)
				}
			} else if output != test.refusal+"\nrefused\n" || unpacked == nil {
				t.Fatalf("got %q, want a refusal with only %q and nothing unpacked", output, test.refusal)
			}
		})
	}
}

func TestLinuxSetupNomadServiceUnit(t *testing.T) {
	t.Parallel()
	output, err := setupHarness(t, t.TempDir(), nomadReleaseBlock(t), "nomad_service_unit\n")
	want := `# Managed by Execution Substrate scripts/70_linux_setup.sh.
[Unit]
Description=Nomad
Documentation=https://developer.hashicorp.com/nomad/docs
Wants=network-online.target
After=network-online.target

[Service]
User=root
Group=root
Type=notify
EnvironmentFile=-/etc/nomad.d/nomad.env
ExecStart=/usr/local/bin/nomad agent -config /etc/nomad.d
ExecReload=/bin/kill -HUP $MAINPID
KillMode=process
KillSignal=SIGINT
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
LimitNPROC=infinity
TasksMax=infinity
OOMScoreAdjust=-1000

[Install]
WantedBy=multi-user.target
`
	if err != nil || output != want {
		t.Fatalf("%v\n%s\nwant\n%s", err, output, want)
	}
}

func TestLinuxSetupInstallsNomadOnlyWhereThereIsNone(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		// installed and other are the versions at the pinned place and at
		// another one on PATH; "" is none. found is the Nomad that a
		// refusal names.
		installed, other, digest string
		found                    string
	}{
		{"a host without Nomad", "", "", nomadAMD64Digest, ""},
		{"the pinned Nomad", "2.1.1", "", nomadAMD64Digest, ""},
		{"an older Nomad there", "2.0.0", "", nomadAMD64Digest, "Nomad v2.0.0 at ROOT/local/nomad"},
		{"a version that only starts alike", "2.1.10", "", nomadAMD64Digest, "Nomad v2.1.10 at ROOT/local/nomad"},
		{"the same version elsewhere", "", "2.1.1", nomadAMD64Digest, "elsewhere"},
		{"an archive with another digest", "", "", nomadARM64Digest, "an archive"},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			for folder, version := range map[string]string{"local": test.installed, "bin": test.other} {
				if err := os.MkdirAll(filepath.Join(root, folder), 0o755); err != nil {
					t.Fatal(err)
				}
				if version != "" {
					testutil.WriteExecutable(t, filepath.Join(root, folder, "nomad"), []byte("#!/bin/bash\n[[ $* == version ]] && echo 'Nomad v"+version+"' && echo more\n"), 0o755)
				}
			}
			functions := nomadReleaseBlock(t) + linuxSetupFunction(t, "install_nomad_release") + linuxSetupFunction(t, "nomad_unit_files_are_roots") +
				linuxSetupFunction(t, "nomad_binary_is_roots") + "NOMAD_BINARY=\"$ROOT/local/nomad\"\nNOMAD_UNIT_PATH=\"$ROOT/nomad.service\"\nPATH=\"$ROOT/local:$PATH\"\n"
			output, err := setupHarness(t, root, functions, "umask 027\ninstall_nomad_release\necho went on\n", "MACHINE=x86_64", "DIGEST="+test.digest, "ARCHIVE_VERSION=2.1.1")
			unit, _ := os.ReadFile(filepath.Join(root, "nomad.service"))
			log, _ := os.ReadFile(filepath.Join(root, "log"))
			if left, _ := os.ReadDir(filepath.Join(root, "tmp")); len(left) != 0 {
				t.Fatalf("the download stayed in the temporary folder: %v", left)
			}
			want := "went on\n"
			switch {
			case test.found == "an archive":
				want = "==> Installing Nomad 2.1.1\nnomad: the archive of Nomad 2.1.1 for amd64 does not have its pinned SHA-256 " + nomadAMD64Digest + "\n"
			case test.found == "elsewhere":
				want = "nomad: this host already has a Nomad at " + root + "/bin/nomad, and this script puts it at " + root + "/local/nomad only. Use a fresh host, or remove that Nomad with /etc/nomad.d and /opt/nomad, which ends every job it knows, and rerun this script.\n"
			case test.found != "":
				want = "nomad: this host already has " + strings.Replace(test.found, "ROOT", root, 1) + ". Move it to Nomad 2.1.1 with 'sudo scripts/remote_alpha_host_updates.sh upgrade-nomad', from a clone that root owns, and rerun this script.\n"
			case test.installed == "":
				want = "==> Installing Nomad 2.1.1\nwent on\n"
			}
			if output != want || (err != nil) != (test.found != "") {
				t.Fatalf("%v\n%s\nwant\n%s", err, output, want)
			}
			if test.found != "" {
				if len(unit) != 0 {
					t.Fatalf("the setup stopped after it wrote %s", unit)
				}
				return
			}
			if fetched := strings.Contains(string(log), "curl "); fetched != (test.installed == "") || !strings.HasSuffix(string(log), "systemctl daemon-reload\n") {
				t.Fatalf("the setup did %s", log)
			}
			if !strings.Contains(string(unit), "\nExecStart="+root+"/local/nomad agent -config /etc/nomad.d\n") {
				t.Fatalf("the unit is %s", unit)
			}
			if version := mustRead(t, filepath.Join(root, "local", "nomad")); !strings.Contains(version, "Nomad v2.1.1") {
				t.Fatal("the pinned Nomad is not installed")
			}
			for name, want := range map[string]os.FileMode{"local/nomad": 0o755, "nomad.service": 0o644} {
				if info, err := os.Stat(filepath.Join(root, name)); err != nil || info.Mode().Perm() != want {
					t.Fatalf("%s: %v %v, want mode %o", name, info, err, want)
				}
			}
		})
	}
}

// Root runs the pinned program, so the setup neither keeps nor writes one that
// someone else could change.
func TestLinuxSetupInstallsNomadOnlyWhereOnlyRootCanChangeIt(t *testing.T) {
	t.Parallel()
	const (
		file   = "Remove it (sudo rm PATH)"
		folder = "Put a folder there that only root can change (sudo chown root:root PATH && sudo chmod go-w PATH)"
	)
	for name, test := range map[string]struct{ setup, path, notRoots, advice string }{
		"a folder that a group can change":     {"chmod 775 local", "local", "", folder},
		"a folder that everyone can change":    {"chmod 757 local", "local", "", folder},
		"another account's folder":             {":", "local", "local", folder},
		"another account's folder, no program": {"rm local/nomad", "local", "local", folder},
		"a link for the folder":                {"mv local there; ln -s there local", "local", "", folder},
		"a file for the folder":                {"rm -r local; echo >local", "local", "", folder},
		"an open folder above":                 {"mkdir usr; mv local usr/local; chmod 777 usr", "usr", "", folder},
		"a program that a group can change":    {"chmod 775 local/nomad", "local/nomad", "", file},
		"a program that everyone can change":   {"chmod 757 local/nomad", "local/nomad", "", file},
		"another account's program":            {":", "local/nomad", "local/nomad", file},
		"a link for the program":               {"mv local/nomad there; ln -s ../there local/nomad", "local/nomad", "", file},
		"a link to nowhere for the program":    {"ln -sf /nowhere local/nomad", "local/nomad", "", file},
		"a folder for the program":             {"rm local/nomad; mkdir local/nomad", "local/nomad", "", file},
	} {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			binary := "$ROOT/local/nomad"
			if test.path == "usr" {
				binary = "$ROOT/usr/local/nomad"
			}
			functions := nomadReleaseBlock(t) + linuxSetupFunction(t, "install_nomad_release") + linuxSetupFunction(t, "nomad_binary_is_roots") +
				"NOMAD_BINARY=\"" + binary + "\"\nNOMAD_UNIT_PATH=\"$ROOT/nomad.service\"\nPATH=\"${NOMAD_BINARY%/*}:$PATH\"\n" +
				"umask 022\nmkdir local\nprintf '#!/bin/bash\\necho Nomad v2.1.1\\n' >local/nomad\nchmod 755 local local/nomad\n"
			output, err := setupHarness(t, root, functions, test.setup+"\ninstall_nomad_release\necho went on\n", "MACHINE=x86_64", "DIGEST="+nomadAMD64Digest, "ARCHIVE_VERSION=2.1.1", "NOT_ROOTS="+test.notRoots)
			path := filepath.Join(root, test.path)
			want := "nomad: " + path + " is a link, or someone other than root can change it, and root runs " + strings.Replace(binary, "$ROOT", root, 1) + ". " + strings.ReplaceAll(test.advice, "PATH", path) + " and rerun this script.\n"
			if err == nil || output != want {
				t.Fatalf("%v\n%s\nwant\n%s", err, output, want)
			}
			for _, left := range []string{"log", "nomad.service"} {
				if _, err := os.Lstat(filepath.Join(root, left)); err == nil {
					t.Fatalf("the setup went on before it refused: %s", left)
				}
			}
		})
	}
}

// systemd runs as root what Nomad's unit file and drop-ins say, so the setup
// goes on only where nobody else can change them. The rule has its own tests.
func TestLinuxSetupInstallsNomadsUnitOnlyWhereOnlyRootCanChangeIt(t *testing.T) {
	const (
		loose   = " belongs to another account than root, or can be written by others, and systemd "
		dropIns = " is a link, belongs to another account than root, or can be written by others, and systemd runs what the files in it say as root; "
		changed = "mkdir -p -m 755 more; mkdir more/nomad.service.d; chmod 775 more/nomad.service.d"
		named   = "mkdir -p -m 755 more/nomad.service.d; printf '[Install]\\nWantedBy=a.target\\n\\tAlias = x.service\\n' >'more/nomad.service.d/a b.conf'; echo \"\\\"$ROOT/more/nomad.service.d/a b.conf\\\" /nonexistent/50.conf\" >dropins"
		alias   = " says 'Alias = x.service' below [Install], and this tool enables nomad.service only when nothing but WantedBy= with targets is there; take that line out, "
		linked  = " is a link that does not keep the name nomad.service on the way to its file, so systemctl enable can enable another unit instead, "
	)
	for name, test := range map[string]struct{ setup, atReload, before, path, says string }{
		"files of root's":                                  {setup: "mkdir -p more/nomad.service.d; echo >more/nomad.service.d/50.conf"},
		"a unit file that a group can change":              {setup: "echo >units/nomad.service; chmod 664 units/nomad.service"},
		"a link for the unit file":                         {setup: "mkdir there; echo >there/nomad.service; chmod 777 there; ln -s ../there/nomad.service units/nomad.service"},
		"a link for the unit file to another unit":         {setup: "mkdir there; echo >there/x.service; chmod 777 there; ln -s ../there/x.service units/nomad.service", path: "units/nomad.service", says: linked},
		"a link for the unit file to itself":               {setup: "ln -s nomad.service units/nomad.service", before: "cannot look at ", path: "units/nomad.service", says: ": Too many levels of symbolic links"},
		"a unit file that starts with another unit":        {setup: "printf '[Install]\\nRequiredBy=x.service\\n' >units/nomad.service"},
		"a folder for units that a group can change":       {setup: "chmod 775 units", path: "units", says: loose + "looks there for what nomad.service runs; "},
		"another unit file that everyone can change":       {setup: "mkdir more; echo >more/nomad.service; chmod 666 more/nomad.service", path: "more/nomad.service", says: loose + "runs what it says as root; "},
		"a folder for drop-ins that a group can change":    {setup: changed, path: "more/nomad.service.d", says: dropIns},
		"another name in a comment":                        {setup: strings.ReplaceAll(named, "Alias", "#Alias")},
		"another name once it is enabled":                  {setup: named, path: "more/nomad.service.d/a b.conf", says: alias},
		"another name that comes with the reload":          {setup: ":", atReload: named, path: "more/nomad.service.d/a b.conf", says: alias},
		"a folder for drop-ins that comes with the reload": {setup: ":", atReload: changed, path: "more/nomad.service.d", says: dropIns},
		"a folder of what starts with it":                  {setup: "mkdir -m 755 more; mkdir more/nomad.service.wants; chmod 775 more/nomad.service.wants", path: "more/nomad.service.wants", says: loose + "looks there for what nomad.service runs; "},
		"another name in the new unit file":                {setup: ":", atReload: "printf '\\n[Install]\\nAlias = x.service\\n' >>units/nomad.service", path: "units/nomad.service", says: alias},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			functions := nomadReleaseBlock(t) + linuxSetupFunction(t, "install_nomad_release") + linuxSetupFunction(t, "nomad_unit_files_are_roots") + linuxSetupFunction(t, "nomad_binary_is_roots") +
				"NOMAD_BINARY=\"$ROOT/local/nomad\"\nNOMAD_UNIT_PATH=\"$ROOT/units/nomad.service\"\nPATH=\"$ROOT/local:$PATH\"\n" +
				// Only root can look everywhere and write there.
				"for tool in python3 install; do eval \"$tool() { [[ \\${FUNCNAME[1]} == sudo ]] && command $tool \\\"\\$@\\\"; }\"; done\n" +
				"umask 022\nmkdir local units\nprintf '#!/bin/bash\\necho Nomad v2.1.1\\n' >local/nomad\nchmod 755 local local/nomad\n"
			output, err := setupHarness(t, root, functions, test.setup+"\ninstall_nomad_release\necho went on\n", "MACHINE=x86_64", "DIGEST="+nomadAMD64Digest, "ARCHIVE_VERSION=2.1.1", "AT_RELOAD="+test.atReload)
			if left, _ := os.ReadDir(filepath.Join(root, "tmp")); len(left) != 0 {
				t.Fatalf("the unit stayed in the temporary folder: %v", left)
			}
			log, _ := os.ReadFile(filepath.Join(root, "log"))
			if test.path == "" || test.atReload != "" {
				info, err := os.Lstat(filepath.Join(root, "units", "nomad.service"))
				if err != nil || info.Mode() != 0o644 || !strings.HasPrefix(mustRead(t, filepath.Join(root, "units", "nomad.service")), "# Managed by Execution Substrate") || string(log) != "systemctl daemon-reload\n" {
					t.Fatalf("the unit file is %v (%v), and the setup did %q", info, err, log)
				}
			} else if len(log) != 0 {
				t.Fatalf("the setup went on before it refused: %s", log)
			}
			if test.path == "" {
				if err != nil || output != "went on\n" {
					t.Fatalf("%v\n%s", err, output)
				}
				return
			}
			if err == nil || !strings.HasPrefix(output, "nomad: "+test.before+unitFileWord(filepath.Join(root, test.path))+test.says) || strings.Contains(output, "went on") {
				t.Fatalf("%v\n%s", err, output)
			}
		})
	}
}

// Each step of installing Nomad's unit looks at how it ended by itself. The
// test calls the function where bash does not stop at a step that fails.
func TestLinuxSetupInstallsNomadsUnitWholeOrStops(t *testing.T) {
	for name, test := range map[string]struct{ setup, atReload, log string }{
		"no temporary folder":     {setup: "mktemp() { return 1; }"},
		"no text for the unit":    {setup: "cat() { return 1; }"},
		"no unit file":            {setup: "install() { return 1; }"},
		"systemd does not reload": {setup: ":", atReload: "return 1", log: "systemctl daemon-reload\n"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			functions := nomadReleaseBlock(t) + linuxSetupFunction(t, "install_nomad_release") + linuxSetupFunction(t, "nomad_unit_files_are_roots") + linuxSetupFunction(t, "nomad_binary_is_roots") +
				"NOMAD_BINARY=\"$ROOT/local/nomad\"\nNOMAD_UNIT_PATH=\"$ROOT/units/nomad.service\"\nPATH=\"$ROOT/local:$PATH\"\n" +
				"umask 022\nmkdir local units\nprintf '#!/bin/bash\\necho Nomad v2.1.1\\n' >local/nomad\nchmod 755 local local/nomad\n"
			output, err := setupHarness(t, root, functions, test.setup+"\ninstall_nomad_release || echo stopped\n", "MACHINE=x86_64", "DIGEST="+nomadAMD64Digest, "ARCHIVE_VERSION=2.1.1", "AT_RELOAD="+test.atReload)
			log, _ := os.ReadFile(filepath.Join(root, "log"))
			if err != nil || output != "stopped\n" || string(log) != test.log {
				t.Fatalf("%v\n%s\nand the setup did %q", err, output, log)
			}
			if _, err := os.Lstat(filepath.Join(root, "units", "nomad.service")); (err == nil) != (test.log != "") {
				t.Errorf("the unit file: %v", err)
			}
			if left, _ := os.ReadDir(filepath.Join(root, "tmp")); len(left) != 0 {
				t.Errorf("the unit stayed in the temporary folder: %v", left)
			}
		})
	}
}

func TestLinuxSetupInstallsTheUpdateWindowFromACopyOnlyRootCanChange(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	scripts := filepath.Join(root, "clone", "scripts")
	if err := os.MkdirAll(filepath.Join(scripts, "internal"), 0o777); err != nil {
		t.Fatal(err)
	}
	run := func() (string, error) {
		return setupHarness(t, root, "CLONE_DIR=\"$ROOT/clone\"\n"+linuxSetupFunction(t, "install_update_window"), "umask 002\ninstall_update_window\necho went on\n")
	}
	output, err := run()
	if want := "update window: the clone has no scripts/remote_alpha_host_updates.sh, so it is not installed; install it from a later commit with 'sudo scripts/remote_alpha_host_updates.sh install-window'\nwent on\n"; err != nil || output != want {
		t.Fatalf("a clone of an older commit: %v\n%s\nwant\n%s", err, output, want)
	}
	// The tool in the clone reports where it runs and who could change it.
	tool := `#!/bin/bash
folder=$(cd "$(dirname "$0")/.." && pwd -P)
echo "$folder $*" >"$ROOT/ran"
find "$folder" -perm -020 -o -perm -002 >"$ROOT/writable"
[[ -f $folder/scripts/internal/part.py ]] && [[ ! -e $ROOT/broken ]]
`
	for name, data := range map[string]string{"remote_alpha_host_updates.sh": tool, "internal/part.py": "part\n"} {
		if err := os.WriteFile(filepath.Join(scripts, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(scripts, name), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	output, err = run()
	if err != nil || output != "==> Installing the update window\nwent on\n" {
		t.Fatalf("%v: %s", err, output)
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if ran := mustRead(t, filepath.Join(root, "ran")); !regexp.MustCompile(`^` + regexp.QuoteMeta(real) + `/root/execution-substrate-setup\.[A-Za-z0-9]{6} install-window\n$`).MatchString(ran) {
		t.Fatalf("the tool ran as %q", ran)
	}
	if writable := mustRead(t, filepath.Join(root, "writable")); writable != "" {
		t.Fatalf("others can change what root runs: %s", writable)
	}
	if left, _ := os.ReadDir(filepath.Join(root, "root")); len(left) != 0 {
		t.Fatalf("the copy stayed: %v", left)
	}
	if err := os.WriteFile(filepath.Join(root, "broken"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err = run(); err == nil || strings.Contains(output, "went on") {
		t.Fatalf("the setup went on without its update window: %s", output)
	}
}
