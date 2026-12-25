package app_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Nomad bootstraps its ACLs once, with a secret that the setup script makes.
// If Nomad gets a secret that nobody kept, only Nomad's bootstrap reset helps.
// These tests run the script's own qualify_supported_substrate and pin that
// it saves the secret first, starts Nomad only after that, and that whatever
// a failed run, a run that was cut off or a second run leaves, no saved
// secret is lost and a rerun finishes.

// setupNomadStandIn is a Nomad that the setup script can bootstrap and
// qualify. secret is what its ACLs were bootstrapped with, "" for not yet.
// asked, if set, runs when the script first asks what a token is, after the
// answer is settled. received, if set, runs before each answer. While
// leaderless, Nomad elects a leader.
type setupNomadStandIn struct {
	*recordingNomadStandIn
	state      sync.Mutex
	secret     string
	asked      func(token string)
	received   func(r *http.Request)
	leaderless bool
}

func startSetupNomadStandIn(t *testing.T) *setupNomadStandIn {
	t.Helper()
	nomad := &setupNomadStandIn{}
	nomad.recordingNomadStandIn = startRecordingNomadStandIn(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		nomad.state.Lock()
		defer nomad.state.Unlock()
		token := r.Header.Get("X-Nomad-Token")
		known := token != "" && token == nomad.secret
		answer := func(value any) { _ = json.NewEncoder(w).Encode(value) }
		if nomad.received != nil {
			nomad.received(r)
		}
		switch r.URL.Path {
		case "/v1/status/leader":
			if nomad.leaderless {
				answer("")
				return
			}
			answer("127.0.0.1:4647")
			return
		case "/v1/acl/bootstrap":
			log := nomad.requests()
			if nomad.secret != "" {
				http.Error(w, "ACL bootstrap already done (reset index: 7)", http.StatusBadRequest)
				return
			}
			body := log[len(log)-1]
			nomad.secret = strings.TrimSuffix(body[strings.Index(body, `"BootstrapSecret":"`)+len(`"BootstrapSecret":"`):], "\"}\n")
			answer(map[string]any{"Type": "management", "SecretID": nomad.secret})
			return
		case "/v1/acl/token/self":
			if nomad.asked != nil {
				defer func(asked func(string)) { asked(token) }(nomad.asked)
				nomad.asked = nil
			}
		}
		if !known {
			http.Error(w, "ACL token not found", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/acl/token/self":
			answer(map[string]any{"Type": "management"})
		case "/v1/agent/self":
			answer(map[string]any{"config": map[string]any{"DevMode": false, "Server": map[string]any{"JobGCThreshold": "24h", "EvalGCThreshold": ""}}, "stats": map[string]any{"serf": map[string]any{"encrypted": "true"}}})
		case "/v1/nodes":
			answer([]any{map[string]any{"ID": "n1", "Name": "n1", "Status": "ready"}})
		case "/v1/node/n1":
			answer(map[string]any{
				"Attributes":    map[string]any{"cpu.totalcompute": "1000"},
				"Drivers":       map[string]any{"docker": map[string]any{"Healthy": true}},
				"NodeResources": map[string]any{"Networks": []any{map[string]any{"Mode": "host"}}},
			})
		default:
			http.NotFound(w, r)
		}
	})
	return nomad
}

func (n *setupNomadStandIn) bootstrappedWith() string {
	n.state.Lock()
	defer n.state.Unlock()
	return n.secret
}

// setupQualifyRun is what one run of qualify_supported_substrate left: its
// output and error, and each command it gave sudo, with what the stand-in
// programs wrote down between them. DIR stands for the token folder.
type setupQualifyRun struct {
	output string
	err    error
	steps  []string
}

// runSetupQualify runs qualify_supported_substrate the way the setup script
// does, with errexit off inside it, and with umask 0, so that a file is
// private only when the script makes it so. sudo runs its command as the
// test's user and writes it down; systemctl and Docker's check do nothing.
// programs are shell scripts that stand in for the programs they are named
// after: "$real" in one is the real program and "$steps" the list of steps.
// The shell writes them, because a program that the test process wrote can be
// busy when it is started.
func runSetupQualify(t *testing.T, nomad *setupNomadStandIn, aclDir string, programs map[string]string) setupQualifyRun {
	t.Helper()
	work := t.TempDir()
	steps := filepath.Join(work, "steps")
	call := "umask 0\nsteps='" + steps + "'\nprograms='" + work + "/programs'\nmkdir \"${programs}\"\n"
	all := map[string]string{
		"systemctl": "exit 0",
		// Only root can give a folder to root.
		"install": "for folder; do :; done\nexec mkdir -m 0755 -- \"$folder\"",
	}
	maps.Copy(all, programs)
	call += setupStandInPrograms(all) + `sudo() {
  if [[ "$1" == flock ]]; then echo "sudo ${*:1:8}" >>"${steps}"; else echo "sudo $*" >>"${steps}"; fi
  "$@"
}
docker_ready_for_operator() { :; }
restart_nomad() { :; }
SUPPORTED_SUBSTRATE_READY=0
` + linuxSetupFunction(t, linuxSetupText(t), "qualify_supported_substrate") + `
if ! qualify_supported_substrate; then
  exit 1
fi
echo "ready=${SUPPORTED_SUBSTRATE_READY}"`
	var run setupQualifyRun
	run.output, run.err = runSetupNomadACLSnippet(t, nomad.URL, nomad.material.caFile, aclDir, 5, os.Geteuid(), call)
	data, err := os.ReadFile(steps)
	if err != nil {
		t.Fatalf("the run gave sudo no command: %v output=%s", err, run.output)
	}
	run.steps = strings.Split(strings.TrimSpace(strings.NewReplacer(aclDir, "DIR", filepath.Dir(aclDir), "NOMAD").Replace(string(data))), "\n")
	return run
}

// setupStandInPrograms is shell text that puts each of the programs first in
// the PATH of the shell that runs it, in the folder "$programs".
func setupStandInPrograms(programs map[string]string) string {
	text := ""
	for name, body := range programs {
		text += `real="$(command -v ` + name + ` || true)"
printf '#!/bin/sh\nreal=%s\nsteps=%s\n' "${real}" "${steps}" >"${programs}/` + name + `"
cat >>"${programs}/` + name + `" <<'PROGRAM'
` + body + `
PROGRAM
chmod 0755 "${programs}/` + name + `"
`
	}
	return text + `PATH="${programs}:${PATH}"
hash -r
`
}

// requireNomadNotStarted: the run ended with this one message of its own,
// before it started Nomad and without a request to it.
func requireNomadNotStarted(t *testing.T, nomad *setupNomadStandIn, run setupQualifyRun, message string) {
	t.Helper()
	var said []string
	for _, line := range strings.Split(run.output, "\n") {
		if strings.HasPrefix(line, "nomad") {
			said = append(said, line)
		}
	}
	if run.err == nil || !slices.Equal(said, []string{message}) {
		t.Fatalf("the run did not end with %q: %v output=%s", message, run.err, run.output)
	}
	for _, step := range run.steps {
		if strings.Contains(step, "systemctl") {
			t.Fatalf("the run went on to Nomad's service: %q", run.steps)
		}
	}
	if requests := nomad.requests(); len(requests) != 0 {
		t.Fatalf("Nomad was asked before the secret was saved: %q", requests)
	}
}

// requireQualifiedWithSavedToken: the run finished, Nomad's ACLs stand with
// the secret that the management token file holds, and that file is private,
// has one name and is alone in its folder. It returns the secret.
func requireQualifiedWithSavedToken(t *testing.T, nomad *setupNomadStandIn, aclDir string, run setupQualifyRun, how string) string {
	t.Helper()
	path := filepath.Join(aclDir, "management-token")
	if run.err != nil || !strings.Contains(run.output, "nomad acl: "+how+"; management token in "+path+" (root only)\n") || !strings.HasSuffix(run.output, "\nready=1\n") {
		t.Fatalf("the run did not finish: %v output=%s", run.err, run.output)
	}
	saved := readNomadTokenFile(t, path)
	if nomad.bootstrappedWith() != saved {
		t.Fatal("Nomad's ACLs do not stand with the saved secret")
	}
	assertNomadTokenFileCustody(t, "management token", path, 0o600)
	entries, err := os.ReadDir(aclDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the run left more than the management token file: %v %v", entries, err)
	}
	return saved
}

func TestLinuxSetupStartsNoNomadBeforeItSavedTheToken(t *testing.T) {
	const fails = "echo 'stand-in: No space left on device' >&2\nexit 1"
	const ending = ", so this run did not start Nomad; fix the error above, then rerun"
	// unless lets the real program run unless the condition holds.
	unless := func(condition string) string { return condition + " || exec \"$real\" \"$@\"\n" }
	for _, test := range []struct {
		name     string
		noFolder bool // the folder is not there yet
		saved    bool // an earlier run saved a secret
		program  string
		body     string
		want     string // the message, with FILE for the token file and FOLDER for its folder
		kept     bool   // the failed run leaves a saved secret for the rerun
	}{
		{
			name: "make the folder", noFolder: true, program: "install", body: fails,
			want: "could not make FOLDER for Nomad's management token",
		},
		{
			name: "remove what an earlier run left", saved: true, program: "rm", body: unless(`[ "$1" = -f ]`) + fails, kept: true,
			want: "could not save Nomad's management token in FILE",
		},
		{
			// It prints a whole secret first: its failure counts all the same.
			name: "make a secret", program: "python3", body: unless(`[ "$2" = -c ]`) + "\"$real\" \"$@\"\n" + fails,
			want: "could not make a management token",
		},
		{
			name: "make a secret that Nomad takes", program: "python3", body: unless(`[ "$2" = -c ]`) + "echo none",
			want: "could not make a management token",
		},
		{
			// The disk takes a part of the secret.
			name: "write the secret", program: "cat", body: "head -c 10\n" + fails,
			want: "could not save Nomad's management token in FILE",
		},
		{
			name: "sync the secret", program: "sync", body: unless(`[ "$1" = -- ]`) + fails,
			want: "could not save Nomad's management token in FILE",
		},
		{
			name: "name the file", program: "ln", body: fails,
			want: "could not save Nomad's management token in FILE",
		},
		{
			name: "remove the temporary name", program: "rm", body: unless(`[ "$1" = -- ]`) + fails, kept: true,
			want: "could not save Nomad's management token in FILE",
		},
		{
			name: "read the saved secret", saved: true, program: "cat", body: fails, kept: true,
			want: "could not read FILE",
		},
		{
			name: "read the saved secret to its end", saved: true, program: "cat", body: "\"$real\" \"$@\"\n" + fails, kept: true,
			want: "could not read FILE",
		},
		{
			name: "sync the name", program: "sync", body: unless(`[ "$1" = -f ]`) + fails, kept: true,
			want: "could not sync FILE to the disk",
		},
		{
			name: "sync the name an earlier run left", saved: true, program: "sync", body: fails, kept: true,
			want: "could not sync FILE to the disk",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			nomad := startSetupNomadStandIn(t)
			aclDir := newNomadACLDir(t)
			path := filepath.Join(aclDir, "management-token")
			if test.noFolder {
				if err := os.Remove(aclDir); err != nil {
					t.Fatal(err)
				}
			}
			before := ""
			if test.saved {
				before = writeUnissuedManagementToken(t, aclDir)
			}

			run := runSetupQualify(t, nomad, aclDir, map[string]string{test.program: test.body})
			requireNomadNotStarted(t, nomad, run, "nomad acl: "+strings.NewReplacer("FILE", path, "FOLDER", aclDir).Replace(test.want)+ending)
			if test.kept {
				kept := readNomadTokenFile(t, path)
				if test.saved && kept != before {
					t.Fatal("the failed run changed the saved secret")
				}
				before = kept
			} else if entries, err := os.ReadDir(aclDir); len(entries) != 0 || (err != nil && !test.noFolder) {
				t.Fatalf("the failed run left something for a rerun to trip over: %v %v", entries, err)
			}

			// The rerun finds nothing in its way.
			run = runSetupQualify(t, nomad, aclDir, nil)
			if saved := requireQualifiedWithSavedToken(t, nomad, aclDir, run, "bootstrapped"); test.kept && saved != before {
				t.Fatal("the rerun did not use the secret that the failed run left")
			}
		})
	}

	// A file that does not hold one token is the operator's to look at.
	for name, content := range map[string]string{
		"an empty file":   "",
		"part of a token": newRandomNomadToken()[:10],
		"two tokens":      newRandomNomadToken() + "\n" + newRandomNomadToken() + "\n",
		"capital letters": "ABCDEF01" + newRandomNomadToken()[8:] + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			nomad := startSetupNomadStandIn(t)
			aclDir := newNomadACLDir(t)
			path := filepath.Join(aclDir, "management-token")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			run := runSetupQualify(t, nomad, aclDir, nil)
			requireNomadNotStarted(t, nomad, run, "nomad acl: "+path+" does not hold one Nomad token, so this run did not start Nomad; put Nomad's management token there (root, 0600), or remove the file if Nomad's ACLs were never bootstrapped, then rerun")
			if kept, err := os.ReadFile(path); err != nil || string(kept) != content {
				t.Fatalf("the refused run changed the file: %v", err)
			}
		})
	}
}

// TestLinuxSetupSavesNomadsTokenInThisOrder: the secret gets its name only
// when its contents are on the disk, Nomad starts only when that name is on
// the disk too, and root does each step.
func TestLinuxSetupSavesNomadsTokenInThisOrder(t *testing.T) {
	programs := map[string]string{
		"sync": `for file; do :; done
echo "$(basename "$0") $1 $(basename "$file") $(wc -c <"$file")" >>"$steps"
exec "$real" "$@"`,
		"ln": `echo ln >>"$steps"
exec "$real" "$@"`,
	}
	untilNomadStarts := func(run setupQualifyRun) string {
		for i, step := range run.steps {
			if strings.Contains(step, "systemctl") {
				return strings.Join(run.steps[:i+1], "\n")
			}
		}
		return strings.Join(run.steps, "\n") + "\nNomad was not started"
	}
	nomad := startSetupNomadStandIn(t)
	aclDir := newNomadACLDir(t)
	if err := os.Remove(aclDir); err != nil {
		t.Fatal(err)
	}
	run := runSetupQualify(t, nomad, aclDir, programs)
	saved := requireQualifiedWithSavedToken(t, nomad, aclDir, run, "bootstrapped")
	if got, want := untilNomadStarts(run), `sudo test -d DIR
sudo install -d -o root -g root -m 0755 DIR
sudo flock -w 60 -E 75 -- NOMAD sh
sync -- management-token.execution-substrate-new 37
ln
sudo cat DIR/management-token
sudo sync -f -- DIR/management-token
sync -f management-token 37
sudo systemctl enable --now nomad`; got != want {
		t.Fatalf("a first run took these steps:\n%s\nwant:\n%s", got, want)
	}

	run = runSetupQualify(t, nomad, aclDir, programs)
	if again := requireQualifiedWithSavedToken(t, nomad, aclDir, run, "enforced"); again != saved {
		t.Fatal("the rerun did not keep the saved secret")
	}
	if got, want := untilNomadStarts(run), `sudo test -d DIR
sudo flock -w 60 -E 75 -- NOMAD sh
sudo cat DIR/management-token
sudo sync -f -- DIR/management-token
sync -f management-token 37
sudo systemctl enable --now nomad`; got != want {
		t.Fatalf("a rerun took these steps:\n%s\nwant:\n%s", got, want)
	}
}

// TestLinuxSetupKeepsWhatIsAtNomadsTokenPath: the setup script never writes
// over the management token's name or through a link there, and what a run
// that was cut off left at the temporary name is removed, not followed.
func TestLinuxSetupKeepsWhatIsAtNomadsTokenPath(t *testing.T) {
	const temporary = "management-token.execution-substrate-new"
	otherFile := func(t *testing.T) (string, func()) {
		other := filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(other, []byte("kept"), 0o644); err != nil {
			t.Fatal(err)
		}
		return other, func() {
			t.Helper()
			if data, err := os.ReadFile(other); err != nil || string(data) != "kept" {
				t.Fatalf("the run wrote through a link at the temporary name: %q %v", data, err)
			}
		}
	}
	couldNotSave := func(path string) string {
		return "nomad acl: could not save Nomad's management token in " + path + ", so this run did not start Nomad; fix the error above, then rerun"
	}
	t.Run("a link to nothing at the name", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		aclDir := newNomadACLDir(t)
		path := filepath.Join(aclDir, "management-token")
		target := filepath.Join(t.TempDir(), "not-mounted")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		requireNomadNotStarted(t, nomad, runSetupQualify(t, nomad, aclDir, nil), couldNotSave(path))
		if got, err := os.Readlink(path); err != nil || got != target {
			t.Fatalf("the refused run changed the link: %q %v", got, err)
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatalf("the refused run wrote through the link: %v", err)
		}
		if entries, err := os.ReadDir(aclDir); err != nil || len(entries) != 1 {
			t.Fatalf("the refused run left a file beside the link: %v %v", entries, err)
		}
	})
	t.Run("a link at the temporary name", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		aclDir := newNomadACLDir(t)
		other, requireKept := otherFile(t)
		if err := os.Symlink(other, filepath.Join(aclDir, temporary)); err != nil {
			t.Fatal(err)
		}
		requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "bootstrapped")
		requireKept()
	})
	t.Run("the saved secret under both names", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		aclDir := newNomadACLDir(t)
		before := writeUnissuedManagementToken(t, aclDir)
		if err := os.Link(filepath.Join(aclDir, "management-token"), filepath.Join(aclDir, temporary)); err != nil {
			t.Fatal(err)
		}
		if saved := requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "bootstrapped"); saved != before {
			t.Fatal("the run did not use the saved secret")
		}
	})
	// The stand-ins put something at a name right after the script's own
	// check of it, as another root process could.
	t.Run("a link that appears at the temporary name", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		aclDir := newNomadACLDir(t)
		other, requireKept := otherFile(t)
		run := runSetupQualify(t, nomad, aclDir, map[string]string{"rm": `"$real" "$@" || exit 1
[ -e "$steps.planted" ] && exit 0
ln -s '` + other + `' '` + filepath.Join(aclDir, temporary) + `' && : >"$steps.planted"`})
		requireNomadNotStarted(t, nomad, run, couldNotSave(filepath.Join(aclDir, "management-token")))
		requireKept()
	})
	t.Run("a folder that appears at the name", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		aclDir := newNomadACLDir(t)
		path := filepath.Join(aclDir, "management-token")
		run := runSetupQualify(t, nomad, aclDir, map[string]string{"sync": `[ "$1" = -- ] && mkdir '` + path + `'
exec "$real" "$@"`})
		requireNomadNotStarted(t, nomad, run, couldNotSave(path))
		if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
			t.Fatalf("the secret went into a folder at the token file's name: %v %v", entries, err)
		}
	})
}

// TestLinuxSetupLosesNoTokenToASecondRun: two setup runs at once share the
// names in the token folder, so they save a secret one after the other, and
// both use the one that got the name.
func TestLinuxSetupLosesNoTokenToASecondRun(t *testing.T) {
	t.Run("both at once", func(t *testing.T) {
		for range 5 {
			nomad := startSetupNomadStandIn(t)
			aclDir := newNomadACLDir(t)
			var runs [2]setupQualifyRun
			var both sync.WaitGroup
			for i := range runs {
				both.Go(func() { runs[i] = runSetupQualify(t, nomad, aclDir, nil) })
			}
			both.Wait()
			saved := readNomadTokenFile(t, filepath.Join(aclDir, "management-token"))
			for _, run := range runs {
				if run.err != nil || !strings.HasSuffix(run.output, "\nready=1\n") {
					t.Fatalf("a run stopped at the other: %v output=%s", run.err, run.output)
				}
			}
			if nomad.bootstrappedWith() != saved {
				t.Fatal("Nomad's ACLs do not stand with the saved secret")
			}
			requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "enforced")
		}
	})
	t.Run("the other does not end", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		aclDir := newNomadACLDir(t)
		// The stand-in waits for no time instead of the 60 seconds.
		run := runSetupQualify(t, nomad, aclDir, map[string]string{"flock": `[ "$1 $2" = "-w 60" ] || exit 1
shift 2
exec "$real" "$4" "$real" -n "$@"`})
		want := "nomad acl: another process has locked " + filepath.Dir(aclDir) + " for 60 seconds\n" +
			"nomad acl: could not save Nomad's management token in " + filepath.Join(aclDir, "management-token") + ", so this run did not start Nomad; fix the error above, then rerun\n"
		if run.err == nil || run.output != want || len(nomad.requests()) != 0 {
			t.Fatalf("the run did not end with %q: %v output=%q", want, run.err, run.output)
		}
		requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "bootstrapped")
	})
	t.Run("the other's secret gets the name", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		aclDir := newNomadACLDir(t)
		theirs := newRandomNomadToken()
		run := runSetupQualify(t, nomad, aclDir, map[string]string{"ln": `echo ` + theirs + ` >"$3" && exec "$real" "$@"`})
		if saved := requireQualifiedWithSavedToken(t, nomad, aclDir, run, "bootstrapped"); saved != theirs {
			t.Fatal("the stand-in did not give the name to the other's secret")
		}
	})
	t.Run("the other bootstraps first", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		nomad.asked = func(token string) { nomad.secret = token }
		aclDir := newNomadACLDir(t)
		requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "enforced")
		if bootstraps := strings.Count(strings.Join(nomad.requests(), "\n"), "POST /v1/acl/bootstrap"); bootstraps != 1 {
			t.Fatalf("the run asked Nomad to bootstrap %d times, want once, after the other", bootstraps)
		}
	})
	t.Run("the ACLs stand with a secret that is not saved", func(t *testing.T) {
		nomad := startSetupNomadStandIn(t)
		nomad.secret = newRandomNomadToken()
		aclDir := newNomadACLDir(t)
		path := filepath.Join(aclDir, "management-token")
		before := ""
		for range 2 {
			run := runSetupQualify(t, nomad, aclDir, nil)
			if want := "nomad acl: ACLs were bootstrapped before and " + path + " does not hold that management token; put it there (root, 0600) or follow Nomad's ACL bootstrap reset procedure, then rerun\n"; run.err == nil || !strings.HasSuffix(run.output, want) {
				t.Fatalf("the run did not refuse a Nomad that another secret bootstrapped: %v output=%s", run.err, run.output)
			}
			kept := readNomadTokenFile(t, path)
			if before != "" && kept != before {
				t.Fatal("the refused run replaced the saved secret")
			}
			before = kept
		}
		// After Nomad's bootstrap reset, the saved secret is used.
		nomad.state.Lock()
		nomad.secret = ""
		nomad.state.Unlock()
		if saved := requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "bootstrapped"); saved != before {
			t.Fatal("the rerun did not use the saved secret")
		}
	})
}

// TestLinuxSetupNamesNoSecretThatItsWriterCutShort: a writer that read the
// secret from another process would take what came through for the whole one
// when that process dies. No shell but the script's own may print it.
func TestLinuxSetupNamesNoSecretThatItsWriterCutShort(t *testing.T) {
	nomad := startSetupNomadStandIn(t)
	aclDir := newNomadACLDir(t)
	output, err := runSetupNomadACLSnippet(t, nomad.URL, nomad.material.caFile, aclDir, 5, os.Geteuid(), `
printf() { [[ "${BASHPID}" == "$$" ]] || kill -KILL "${BASHPID}"; builtin printf "$@"; }
echo() { [[ "${BASHPID}" == "$$" ]] || kill -KILL "${BASHPID}"; builtin echo "$@"; }
save_nomad_management_token || exit 1`)
	if err != nil {
		t.Fatalf("a process between the secret and its file died: %v output=%s", err, output)
	}
	requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "bootstrapped")
}

// TestLinuxSetupBootstrapNeedsNoFileOnceNomadRuns: a full /tmp after Nomad's
// start does not keep its ACLs from being bootstrapped.
func TestLinuxSetupBootstrapNeedsNoFileOnceNomadRuns(t *testing.T) {
	nomad := startSetupNomadStandIn(t)
	aclDir := newNomadACLDir(t)
	run := runSetupQualify(t, nomad, aclDir, map[string]string{"mktemp": "echo 'stand-in: No space left on device' >&2\nexit 1"})
	if run.err == nil || !strings.Contains(run.output, "nomad acl: bootstrapped; management token in ") {
		t.Fatalf("the ACLs were not bootstrapped without a temporary file: %v output=%s", run.err, run.output)
	}
	requireQualifiedWithSavedToken(t, nomad, aclDir, runSetupQualify(t, nomad, aclDir, nil), "enforced")
}

// TestLinuxSetupBootstrapReadsNomadsAnswers: only Nomad's own 200 for a
// management token counts as one, and a refusal quotes Nomad's answer. The
// saved secret stays whatever Nomad answers.
func TestLinuxSetupBootstrapReadsNomadsAnswers(t *testing.T) {
	long := strings.Repeat("0123456789", 30)
	for _, test := range []struct {
		name            string
		self            int // 0: Nomad closes the connection
		selfBody        string
		second          bool // Nomad closes it at the second question about the saved secret
		bootstrap       int  // 0 as above
		bootstrapBody   string
		want            string // the run's last line, with FILE for the token file
		wantNoBootstrap bool
		cut             string // the path whose answer ends before its end
	}{
		{
			name: "Nomad without ACLs", self: http.StatusOK, selfBody: `{"AccessorID":"acls-disabled","Type":"client"}`, wantNoBootstrap: true,
			want: "nomad acl: Nomad still runs without ACLs; restart nomad.service so it reads the acl block",
		},
		{
			name: "the saved secret is another token", self: http.StatusOK, selfBody: `{"AccessorID":"a","Type":"client"}`,
			bootstrap: http.StatusBadRequest, bootstrapBody: "ACL Bootstrap already done (reset index: 7)\n",
			want: "nomad acl: ACLs were bootstrapped before and FILE does not hold that management token; put it there (root, 0600) or follow Nomad's ACL bootstrap reset procedure, then rerun",
		},
		{
			name: "no answer about the saved secret", self: 0, wantNoBootstrap: true,
			want: "nomad acl: the management token check got no answer; FILE is kept, and the script can be run again",
		},
		{
			name: "no answer about the saved secret after the refusal", self: http.StatusForbidden, second: true,
			bootstrap: http.StatusBadRequest, bootstrapBody: "ACL Bootstrap already done (reset index: 7)\n",
			want: "nomad acl: ACLs were bootstrapped before, but Nomad did not say whether it knows the token in FILE (HTTP 000); rerun this script",
		},
		{
			name: "an error about the saved secret", self: http.StatusInternalServerError, selfBody: "No cluster leader",
			bootstrap: http.StatusBadRequest, bootstrapBody: "ACL Bootstrap already done (reset index: 7)\n",
			want: "nomad acl: ACLs were bootstrapped before, but Nomad did not say whether it knows the token in FILE (HTTP 500); rerun this script",
		},
		{
			name: "errors", self: http.StatusInternalServerError, selfBody: `{"Type":"management"}`,
			bootstrap: http.StatusInternalServerError, bootstrapBody: long + "\n",
			want: "nomad acl: bootstrap returned HTTP 500: " + long[:200],
		},
		{
			name: "a short error", self: http.StatusForbidden, bootstrap: http.StatusBadGateway, bootstrapBody: "no\nleader\n",
			want: "nomad acl: bootstrap returned HTTP 502: no\nleader",
		},
		{
			name: "another refusal", self: http.StatusForbidden, bootstrap: http.StatusBadRequest, bootstrapBody: "Invalid acl token\n",
			want: "nomad acl: bootstrap returned HTTP 400: Invalid acl token",
		},
		{
			name: "that refusal in an error", self: http.StatusForbidden,
			bootstrap: http.StatusInternalServerError, bootstrapBody: "ACL bootstrap already done (reset index: 7)\n",
			want: "nomad acl: bootstrap returned HTTP 500: ACL bootstrap already done (reset index: 7)",
		},
		{
			name: "no answer", self: http.StatusForbidden,
			want: "nomad acl: bootstrap returned HTTP 000: ",
		},
		{
			name: "an answer about the saved secret cut short", cut: "/v1/acl/token/self", self: http.StatusOK, selfBody: `{"Type":"management"}`, wantNoBootstrap: true,
			want: "nomad acl: the management token check got no answer; FILE is kept, and the script can be run again",
		},
		{
			name: "an answer to the bootstrap cut short", cut: "/v1/acl/bootstrap", self: http.StatusForbidden,
			bootstrap: http.StatusOK, bootstrapBody: `{"Type":"management"}`,
			want: "nomad acl: bootstrap returned HTTP 000: ",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			nomad := startRecordingNomadStandIn(t, func(w http.ResponseWriter, r *http.Request, seen int) {
				status, body := http.StatusOK, `"127.0.0.1:4647"`
				switch r.URL.Path {
				case "/v1/acl/token/self":
					status, body = test.self, test.selfBody
					// The leader, the first question and the bootstrap come before it.
					if test.second && seen == 4 {
						status = 0
					}
				case "/v1/acl/bootstrap":
					status, body = test.bootstrap, test.bootstrapBody
				}
				if status == 0 {
					panic(http.ErrAbortHandler)
				}
				cut := test.cut == r.URL.Path
				if cut {
					w.Header().Set("Content-Length", "1000")
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
				if cut {
					w.(http.Flusher).Flush()
					panic(http.ErrAbortHandler)
				}
			})
			aclDir := newNomadACLDir(t)
			before := writeUnissuedManagementToken(t, aclDir)
			output, err := runSetupNomadACLBootstrap(t, nomad.URL, nomad.material.caFile, aclDir, 5)
			path := filepath.Join(aclDir, "management-token")
			if err == nil || output != strings.ReplaceAll(test.want, "FILE", path)+"\n" {
				t.Fatalf("the run did not end with %q: %v output=%q", test.want, err, output)
			}
			if asked := strings.Contains(strings.Join(nomad.requests(), "\n"), "POST /v1/acl/bootstrap"); asked == test.wantNoBootstrap {
				t.Fatalf("requests were %q", nomad.requests())
			}
			if readNomadTokenFile(t, path) != before {
				t.Fatal("the run changed the saved secret")
			}
		})
	}
}

// TestLinuxSetupSummaryNamesNomadsTokenOnlyAfterQualification: the closing
// text says that the file holds Nomad's management token only when the run
// used it.
func TestLinuxSetupSummaryNamesNomadsTokenOnlyAfterQualification(t *testing.T) {
	const claim = "the bootstrap management token is in /k (root only)"
	block := linuxSetupTopLevelIf(t, linuxSetupText(t), "the bootstrap management token is in")
	for ready, want := range map[string]string{
		"1": claim,
		"0": "this run did not qualify Nomad, so it makes no claim that /k (root only) holds Nomad's management token",
	} {
		command := exec.Command("bash", "-c", "set -euo pipefail\n"+block, "bash")
		command.Env = []string{"PATH=" + os.Getenv("PATH"), "SUPPORTED_SUBSTRATE_READY=" + ready, "NOMAD_ACL_MANAGEMENT_TOKEN_FILE=/k"}
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), want) || strings.Contains(string(output), claim) != (ready == "1") {
			t.Errorf("summary with SUPPORTED_SUBSTRATE_READY=%s: %v %q", ready, err, output)
		}
	}
}
