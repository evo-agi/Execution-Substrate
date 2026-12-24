package app_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Nomad bootstraps its ACLs once, with a secret that the setup script makes.
// If Nomad gets a secret that nobody kept, only Nomad's bootstrap reset helps.
// These tests pin that the setup script sends Nomad nothing until that secret
// is saved: each step of saving it fails once, and a rerun then finishes.

// setupTokenStandIn is a Nomad whose ACLs are not bootstrapped until the
// setup script bootstraps them.
func setupTokenStandIn(t *testing.T, onToken func()) *recordingNomadStandIn {
	t.Helper()
	return startRecordingNomadStandIn(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		switch r.URL.Path {
		case "/v1/status/leader":
			_ = json.NewEncoder(w).Encode("127.0.0.1:4647")
		case "/v1/acl/bootstrap":
			_ = json.NewEncoder(w).Encode(map[string]any{"Type": "management"})
		default:
			if onToken != nil {
				onToken()
			}
			http.Error(w, "ACL token not found", http.StatusForbidden)
		}
	})
}

// runSetupTokenBootstrap runs bootstrap_nomad_acl the way the setup script
// does, with errexit off inside it, and with umask 0, so that a file is
// private only when the script makes it so. programs are shell scripts that
// stand in for the programs they are named after; "$real" in one is the real
// program. The shell writes them, because a program that the test process
// wrote can be busy when it is started.
func runSetupTokenBootstrap(t *testing.T, standIn *recordingNomadStandIn, aclDir string, programs map[string]string) (string, error) {
	t.Helper()
	call := "umask 0\nprograms='" + t.TempDir() + "'\n"
	for name, body := range programs {
		call += `real="$(command -v ` + name + `)"
printf '#!/bin/sh\nreal=%s\n' "${real}" >"${programs}/` + name + `"
cat >>"${programs}/` + name + `" <<'PROGRAM'
` + body + `
PROGRAM
chmod 0755 "${programs}/` + name + `"
`
	}
	call += `PATH="${programs}:${PATH}"
hash -r
bootstrap_nomad_acl || exit 1`
	return runSetupNomadACLSnippet(t, standIn.URL, standIn.material.caFile, aclDir, 5, os.Geteuid(), call)
}

// requireOnlyLeaderQuestions: Nomad was asked for its leader and got nothing
// else, so no secret reached it.
func requireOnlyLeaderQuestions(t *testing.T, standIn *recordingNomadStandIn) {
	t.Helper()
	requests := standIn.requests()
	if len(requests) == 0 {
		t.Fatal("the bootstrap did not get as far as Nomad's leader")
	}
	for _, request := range requests {
		if request != "GET /v1/status/leader token= body=" {
			t.Fatalf("Nomad got more than leader questions: %q", requests)
		}
	}
}

// requireBootstrappedWithSavedToken: the run bootstrapped Nomad with the
// secret that the management token file holds, private to its owner, and left
// nothing else in the folder. It returns the secret.
func requireBootstrappedWithSavedToken(t *testing.T, standIn *recordingNomadStandIn, aclDir string, output string, err error) string {
	t.Helper()
	path := filepath.Join(aclDir, "management-token")
	if err != nil || !strings.Contains(output, "nomad acl: bootstrapped; management token in "+path+" (root only)") {
		t.Fatalf("the bootstrap did not finish: %v output=%s", err, output)
	}
	saved := readNomadTokenFile(t, path)
	requests := standIn.requests()
	if got, want := requests[len(requests)-1], `POST /v1/acl/bootstrap token= body={"BootstrapSecret":"`+saved+`"}`; strings.TrimSpace(got) != want {
		t.Fatal("Nomad was not bootstrapped with the saved secret")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0o600 {
		t.Fatalf("the management token file is not a private regular file: %v %v", info, err)
	}
	entries, err := os.ReadDir(aclDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the bootstrap left more than the management token file: %v %v", entries, err)
	}
	return saved
}

func TestLinuxSetupSendsNomadNoSecretItCouldNotSave(t *testing.T) {
	const fails = "echo 'stand-in: No space left on device' >&2\nexit 1"
	for _, test := range []struct {
		name     string
		noFolder bool // the folder is not there yet
		saved    bool // an earlier run saved a secret
		program  string
		body     string
		want     string // the refusal, with FILE for the token file and FOLDER for its folder
		kept     bool   // the failed run leaves a saved secret for the rerun
	}{
		{
			name: "make the folder", noFolder: true, program: "install", body: fails,
			want: "nomad acl: could not make FOLDER for Nomad's management token, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			name: "read the saved secret", saved: true, program: "cat", body: fails, kept: true,
			want: "nomad acl: could not read FILE, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			// It prints a whole secret first: its failure counts all the same.
			name: "read the saved secret to its end", saved: true, program: "cat", body: "\"$real\" \"$@\"\n" + fails, kept: true,
			want: "nomad acl: could not read FILE, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			name: "make a secret", program: "python3", body: "\"$real\" \"$@\"\n" + fails,
			want: "nomad acl: could not make a management token, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			// The disk takes a part of the secret.
			name: "write the secret", program: "cat", body: "head -c 10\n" + fails,
			want: "nomad acl: could not save Nomad's management token in FILE, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			name: "sync the secret", program: "sync", body: "[ \"$1\" != -- ] && exec \"$real\" \"$@\"\n" + fails,
			want: "nomad acl: could not save Nomad's management token in FILE, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			name: "name the file", program: "ln", body: fails,
			want: "nomad acl: could not save Nomad's management token in FILE, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			name: "sync the name", program: "sync", body: "[ \"$1\" != -f ] && exec \"$real\" \"$@\"\n" + fails, kept: true,
			want: "nomad acl: could not sync FILE to the disk, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			name: "sync the name an earlier run left", saved: true, program: "sync", body: fails, kept: true,
			want: "nomad acl: could not sync FILE to the disk, so no token was sent to Nomad; fix the error above, then rerun",
		},
		{
			name: "make the file for Nomad's answer", program: "mktemp", body: fails, kept: true,
			want: "stand-in: No space left on device",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			standIn := setupTokenStandIn(t, nil)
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

			output, err := runSetupTokenBootstrap(t, standIn, aclDir, map[string]string{test.program: test.body})
			want := strings.NewReplacer("FILE", path, "FOLDER", aclDir).Replace(test.want)
			if err == nil || !strings.HasSuffix(output, "stand-in: No space left on device\n"+strings.TrimPrefix(want+"\n", "stand-in: No space left on device\n")) {
				t.Fatalf("the bootstrap did not end with its refusal: %v output=%s", err, output)
			}
			requireOnlyLeaderQuestions(t, standIn)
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
			if test.noFolder {
				if err := os.Mkdir(aclDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			output, err = runSetupTokenBootstrap(t, standIn, aclDir, nil)
			if saved := requireBootstrappedWithSavedToken(t, standIn, aclDir, output, err); test.kept && saved != before {
				t.Fatal("the rerun did not use the secret that the failed run left")
			}
		})
	}
}

// TestLinuxSetupSyncsNomadsSecretBeforeNomadSeesIt: the secret gets its name
// only when it is whole and synced, and Nomad gets it only when that name is
// synced too. The stand-ins write down each step before they do it, and the
// Nomad stand-in reads the steps when the secret first reaches it.
func TestLinuxSetupSyncsNomadsSecretBeforeNomadSeesIt(t *testing.T) {
	steps := filepath.Join(t.TempDir(), "steps")
	programs := map[string]string{
		"sync": `for file; do :; done
echo "$(basename "$0") $1 $(basename "${file}") $(wc -c <"${file}")" >>'` + steps + `'
exec "$real" "$@"`,
		"ln": `echo ln >>'` + steps + `'
exec "$real" "$@"`,
	}
	seen := ""
	standIn := setupTokenStandIn(t, func() {
		data, _ := os.ReadFile(steps)
		seen = string(data)
	})
	aclDir := newNomadACLDir(t)
	output, err := runSetupTokenBootstrap(t, standIn, aclDir, programs)
	saved := requireBootstrappedWithSavedToken(t, standIn, aclDir, output, err)
	if want := "sync -- management-token.execution-substrate-new 37\nln\nsync -f management-token 37\n"; seen != want {
		t.Fatalf("the secret reached Nomad after these steps:\n%swant:\n%s", seen, want)
	}

	// A file that an earlier run left gets its name synced as well.
	if err := os.Remove(steps); err != nil {
		t.Fatal(err)
	}
	output, err = runSetupTokenBootstrap(t, standIn, aclDir, programs)
	if again := requireBootstrappedWithSavedToken(t, standIn, aclDir, output, err); again != saved {
		t.Fatal("the rerun did not keep the saved secret")
	}
	if want := "sync -f management-token 37\n"; seen != want {
		t.Fatalf("the saved secret reached Nomad after these steps:\n%swant:\n%s", seen, want)
	}
}

// TestLinuxSetupKeepsWhatIsAtNomadsTokenPath: the setup script never writes
// over the management token's name or through a link there, and what a run
// that was cut off left at the temporary name is replaced, not followed.
func TestLinuxSetupKeepsWhatIsAtNomadsTokenPath(t *testing.T) {
	t.Run("a link to nothing at the name", func(t *testing.T) {
		standIn := setupTokenStandIn(t, nil)
		aclDir := newNomadACLDir(t)
		path := filepath.Join(aclDir, "management-token")
		target := filepath.Join(t.TempDir(), "not-mounted")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		output, err := runSetupTokenBootstrap(t, standIn, aclDir, nil)
		if err == nil || !strings.Contains(output, "nomad acl: could not save Nomad's management token in "+path+", so no token was sent to Nomad") {
			t.Fatalf("the bootstrap took a link for a free name: %v output=%s", err, output)
		}
		requireOnlyLeaderQuestions(t, standIn)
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
	t.Run("leftovers at the temporary name", func(t *testing.T) {
		standIn := setupTokenStandIn(t, nil)
		aclDir := newNomadACLDir(t)
		other := filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(other, []byte("kept"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, filepath.Join(aclDir, "management-token.execution-substrate-new")); err != nil {
			t.Fatal(err)
		}
		output, err := runSetupTokenBootstrap(t, standIn, aclDir, nil)
		requireBootstrappedWithSavedToken(t, standIn, aclDir, output, err)
		if data, err := os.ReadFile(other); err != nil || string(data) != "kept" {
			t.Fatalf("the run wrote through a link at the temporary name: %q %v", data, err)
		}
	})
	// The stand-ins put something at a name right after the script's own
	// check of it, as another root process could.
	t.Run("a link that appears at the temporary name", func(t *testing.T) {
		standIn := setupTokenStandIn(t, nil)
		aclDir := newNomadACLDir(t)
		other := filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(other, []byte("kept"), 0o644); err != nil {
			t.Fatal(err)
		}
		output, err := runSetupTokenBootstrap(t, standIn, aclDir, map[string]string{"rm": `"$real" "$@" || exit 1
[ -e '` + aclDir + `/planted' ] && exit 0
ln -s '` + other + `' '` + aclDir + `/management-token.execution-substrate-new' && : >'` + aclDir + `/planted'`})
		if err == nil || !strings.Contains(output, "nomad acl: could not save Nomad's management token in ") {
			t.Fatalf("the bootstrap wrote to a link: %v output=%s", err, output)
		}
		requireOnlyLeaderQuestions(t, standIn)
		if data, err := os.ReadFile(other); err != nil || string(data) != "kept" {
			t.Fatalf("the run wrote through a link at the temporary name: %q %v", data, err)
		}
	})
	t.Run("a folder that appears at the name", func(t *testing.T) {
		standIn := setupTokenStandIn(t, nil)
		aclDir := newNomadACLDir(t)
		path := filepath.Join(aclDir, "management-token")
		output, err := runSetupTokenBootstrap(t, standIn, aclDir, map[string]string{"sync": `[ "$1" = -- ] && mkdir '` + path + `'
exec "$real" "$@"`})
		if err == nil || !strings.Contains(output, "nomad acl: could not save Nomad's management token in "+path+", so no token was sent to Nomad") {
			t.Fatalf("the bootstrap took a folder for the token file: %v output=%s", err, output)
		}
		requireOnlyLeaderQuestions(t, standIn)
		if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
			t.Fatalf("the secret went into a folder at the token file's name: %v %v", entries, err)
		}
	})
}
