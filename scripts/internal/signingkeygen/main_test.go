package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"execution-substrate/internal/knownkeys"
)

func readSigner(t *testing.T, path string) signer {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("%s: mode %v, want a regular file with mode 0600", path, info.Mode())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 4 {
		t.Fatalf("%s holds keys %v, want exactly algorithm, key_id, private_key_hex and public_key_hex", path, keys)
	}
	var s signer
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestGenerateWritesAFreshKeyOnlyItsOwnerCanRead generates each role twice,
// so a generator that gave either role the same key again fails here.
func TestGenerateWritesAFreshKeyOnlyItsOwnerCanRead(t *testing.T) {
	dir := t.TempDir()
	seen := map[string]bool{}
	for _, role := range []string{"ags", "egs", "ags", "egs"} {
		path := filepath.Join(dir, role+"-"+hex.EncodeToString([]byte{byte(len(seen))})+".json")
		// A permissive umask must not widen the file.
		old := syscall.Umask(0)
		public, err := generate(role, path, rand.Reader)
		syscall.Umask(old)
		if err != nil {
			t.Fatal(err)
		}
		full := readSigner(t, path)
		seed, err := hex.DecodeString(full.PrivateKeyHex)
		if err != nil || len(seed) != ed25519.SeedSize {
			t.Fatalf("private_key_hex is not a 32-byte seed: %q", full.PrivateKeyHex)
		}
		derived := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if full.Algorithm != "ed25519" || full.PublicKeyHex != hex.EncodeToString(derived) {
			t.Fatalf("written signer does not hold a matching Ed25519 key pair: %+v", full)
		}
		sum := sha256.Sum256(derived)
		if full.KeyID != role+"-"+hex.EncodeToString(sum[:8]) {
			t.Fatalf("key ID %q is not %s- and 16 hex digits of the SHA-256 of the public key", full.KeyID, role)
		}
		if public.PrivateKeyHex != "" || public.KeyID != full.KeyID || public.PublicKeyHex != full.PublicKeyHex || public.Algorithm != "ed25519" {
			t.Fatalf("public part %+v does not match the written key, or carries the private key", public)
		}
		if err := knownkeys.Check("generated", derived); err != nil {
			t.Fatal(err)
		}
		if seen[full.PublicKeyHex] {
			t.Fatal("two runs generated the same key")
		}
		seen[full.PublicKeyHex] = true
	}
}

func TestGenerateRefusesAnythingAlreadyAtThePath(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{existing, link, dir} {
		if _, err := generate("ags", path, rand.Reader); err == nil {
			t.Fatalf("generate replaced or followed %s", path)
		}
	}
	if data, err := os.ReadFile(existing); err != nil || string(data) != "keep" {
		t.Fatalf("existing file changed: %q %v", data, err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("generate wrote through a symbolic link: %v", err)
	}
}

// A broken random source that returns one byte repeated would give a known
// key; generate refuses it and writes nothing.
func TestGenerateRefusesAKnownKeyFromABrokenRandomSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ags.json")
	_, err := generate("ags", path, bytes.NewReader(bytes.Repeat([]byte{0x11}, 64)))
	if err == nil || !strings.Contains(err.Error(), "is a known key") {
		t.Fatalf("got %v, want the known-key refusal", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("a refused key was written: %v", err)
	}
}

func TestGenerateRefusesAFailedRandomSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ags.json")
	_, err := generate("ags", path, bytes.NewReader([]byte{0x11}))
	if err == nil {
		t.Fatal("generate succeeded after its random source failed")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("a key was written after the random source failed: %v", err)
	}
}

// The command prints only the public part, and only after the file holds
// the key; usage errors exit 2 and write nothing.
func TestCommandPrintsOnlyThePublicPart(t *testing.T) {
	bin := buildCommand(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "egs.json")
	var stdout, stderr bytes.Buffer
	run := exec.Command(bin, "egs", path)
	run.Stdout, run.Stderr = &stdout, &stderr
	if err := run.Run(); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	full := readSigner(t, path)
	if !strings.HasPrefix(full.KeyID, "egs-") {
		t.Fatalf("key ID %q does not begin with the role %q", full.KeyID, "egs-")
	}
	var printed map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &printed); err != nil {
		t.Fatalf("stdout is not one JSON object: %q", stdout.String())
	}
	want := map[string]string{"algorithm": "ed25519", "key_id": full.KeyID, "public_key_hex": full.PublicKeyHex}
	if len(printed) != len(want) {
		t.Fatalf("stdout %v, want %v", printed, want)
	}
	for k, v := range want {
		if printed[k] != v {
			t.Fatalf("stdout %v, want %v", printed, want)
		}
	}
	if strings.Contains(stdout.String()+stderr.String(), full.PrivateKeyHex) {
		t.Fatal("the private key reached stdout or stderr")
	}
	for _, args := range [][]string{{}, {"ags"}, {"cgs", filepath.Join(dir, "x.json")}, {"ags", "relative.json"}, {"ags", filepath.Join(dir, "y.json"), "extra"}} {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 {
			t.Fatalf("args %q: %v, want exit status 2", args, err)
		}
		if stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage:") {
			t.Fatalf("args %q: stdout %q, stderr %q; want no stdout and a usage message on stderr", args, stdout.String(), stderr.String())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("usage errors wrote files: %v %v", entries, err)
	}

	// A refused path exits 1, prints no public part and says why on stderr.
	refusedDir := t.TempDir()
	existing := filepath.Join(refusedDir, "existing.json")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	var refusedOut, refusedErr bytes.Buffer
	refused := exec.Command(bin, "ags", existing)
	refused.Stdout, refused.Stderr = &refusedOut, &refusedErr
	err = refused.Run()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 1 {
		t.Fatalf("refused path: %v, want exit status 1; stderr: %s", err, refusedErr.String())
	}
	if refusedOut.Len() != 0 || refusedErr.Len() == 0 {
		t.Fatalf("refused path: stdout %q, stderr %q; want no stdout and the reason on stderr", refusedOut.String(), refusedErr.String())
	}
	if data, err := os.ReadFile(existing); err != nil || string(data) != "keep" {
		t.Fatalf("refused path changed the existing file: %q %v", data, err)
	}
}

// buildCommand builds the command as setup runs it.
func buildCommand(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "signingkeygen")
	build := exec.Command("go", "build", "-o", bin, "execution-substrate/scripts/internal/signingkeygen")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// TestCommandWritesADifferentKeyOnEveryRun runs the built command, so it sees
// the random source the command itself uses, which the tests of generate
// pass in: every run writes a key no other run wrote (red-team RT75-3 of ES
// PR #75).
func TestCommandWritesADifferentKeyOnEveryRun(t *testing.T) {
	bin := buildCommand(t)
	dir := t.TempDir()
	seen := map[string]string{}
	for _, role := range []string{"ags", "egs"} {
		for run := 0; run < 4; run++ {
			path := filepath.Join(dir, role+"-"+strconv.Itoa(run)+".json")
			command := exec.Command(bin, role, path)
			command.Dir = dir
			if out, err := command.CombinedOutput(); err != nil {
				t.Fatalf("run: %v\n%s", err, out)
			}
			private := readSigner(t, path).PrivateKeyHex
			if earlier, ok := seen[private]; ok {
				t.Fatalf("%s holds the private key that %s already holds: the command's random source repeats", path, earlier)
			}
			seen[private] = path
		}
	}
}

// TestGenerateRefusesAFolderOthersCanWrite: in a folder that another user
// can write, that user could replace the key file before it is copied into
// a config. The sticky bit keeps others from replacing a file they do not
// own, as in /tmp.
func TestGenerateRefusesAFolderOthersCanWrite(t *testing.T) {
	for _, c := range []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o700, true}, {0o755, true}, {0o750, true}, {os.ModeSticky | 0o777, true}, {os.ModeSticky | 0o770, true},
		{0o777, false}, {0o770, false}, {0o720, false}, {0o702, false},
	} {
		dir := filepath.Join(t.TempDir(), "keys")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, c.mode); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "ags.json")
		_, err := generate("ags", path, rand.Reader)
		if c.ok && err != nil {
			t.Errorf("folder mode %v refused: %v", c.mode, err)
		}
		if !c.ok {
			if err == nil || !strings.Contains(err.Error(), "could replace the key file") {
				t.Errorf("folder mode %v: got %v, want the refusal of a folder others can write", c.mode, err)
			}
			if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
				t.Errorf("folder mode %v: a key was written: %v", c.mode, statErr)
			}
		}
	}
}

// TestCheckFolderRefusesAFolderAnotherUserOwns: the owner of a folder can
// replace any file in it, sticky bit or not, so a folder another user owns
// is refused. One root owns is not, since root could replace the key file
// anyway. The folder has the sticky bit and mode 1777, so that only the
// owner rule can refuse it.
func TestCheckFolderRefusesAFolderAnotherUserOwns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	owner := os.Geteuid()
	if owner == 0 {
		// Root gives the folder to another account, and then generate,
		// which judges the folder with root's own ID, must refuse it too.
		owner = 65534
		if err := os.Chown(dir, owner, -1); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "ags.json")
		if _, err := generate("ags", path, rand.Reader); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
			t.Errorf("root generating into a folder uid %d owns: got %v, want the refusal naming the other owner", owner, err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("a key was written into a folder another user owns: %v", err)
		}
	}
	if err := checkFolder(dir, owner); err != nil {
		t.Errorf("a folder of the user's own: %v", err)
	}
	for _, other := range []int{owner + 1, 0} {
		if err := checkFolder(dir, other); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
			t.Errorf("a folder uid %d owns, judged for uid %d: got %v, want the refusal naming the other owner", owner, other, err)
		}
	}
	// A folder root owns and only root can write is a safe place for anyone.
	if err := checkFolder("/", owner+1); err != nil {
		t.Errorf("a folder root owns: %v", err)
	}
}

func TestCheckFolderRefusesAPathThatIsNotAFolder(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-folder")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkFolder(file, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "is not a folder") {
		t.Errorf("a file as the folder: got %v, want the refusal that it is not a folder", err)
	}
	if err := checkFolder(filepath.Join(dir, "missing"), os.Geteuid()); err == nil || !strings.Contains(err.Error(), "inspect the folder") {
		t.Errorf("a folder that does not exist: got %v, want the refusal to inspect it", err)
	}
}

// runRefusedCommand runs cmd, which must refuse and exit with a status, and
// returns its captured output and status.
func runRefusedCommand(t *testing.T, cmd *exec.Cmd) (string, string, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("run %v: %v, want a refusal exit status\nstdout: %q\nstderr: %q", cmd.Args, err, stdout.String(), stderr.String())
	}
	t.Logf("run %v exited %d; stdout=%q stderr=%q", cmd.Args, exit.ExitCode(), stdout.String(), stderr.String())
	return stdout.String(), stderr.String(), exit.ExitCode()
}

func checkOutputHasNoPrivateKey(t *testing.T, output, privateKey string) {
	t.Helper()
	if strings.Contains(output, privateKey) {
		t.Fatalf("refused output holds the private key %q: %q", privateKey, output)
	}
	if strings.Contains(output, `"private_key_hex"`) {
		t.Fatalf("refused output names private_key_hex: %q", output)
	}
}

// TestCommandRefusesBadUsageFailedWritesAndAFullOutput starts the built
// command for each refusal and checks its exit status, the reason on its
// error stream, that it writes nothing to its output stream where the case
// names one, that no part of a key file stays behind, and that no output
// holds a private key.
func TestCommandRefusesBadUsageFailedWritesAndAFullOutput(t *testing.T) {
	bin := buildCommand(t)
	goodPath := filepath.Join(t.TempDir(), "ags.json")
	goodCmd := exec.Command(bin, "ags", goodPath)
	var goodOut, goodErr bytes.Buffer
	goodCmd.Stdout, goodCmd.Stderr = &goodOut, &goodErr
	if err := goodCmd.Run(); err != nil {
		t.Fatalf("good run: %v\nstdout: %s\nstderr: %s", err, goodOut.String(), goodErr.String())
	}
	good := readSigner(t, goodPath)

	usageCases := []struct {
		name string
		args func(dir string) []string
	}{
		{"no argument", func(string) []string { return nil }},
		{"one argument", func(string) []string { return []string{"ags"} }},
		{"three arguments", func(dir string) []string { return []string{"ags", filepath.Join(dir, "x.json"), "extra"} }},
		{"service other than ags and egs", func(dir string) []string { return []string{"cgs", filepath.Join(dir, "x.json")} }},
		{"path that is not absolute", func(string) []string { return []string{"ags", "relative.json"} }},
	}
	for _, tc := range usageCases {
		t.Run("usage: "+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command(bin, tc.args(dir)...)
			cmd.Dir = dir
			stdout, stderr, exit := runRefusedCommand(t, cmd)
			if exit != 2 {
				t.Fatalf("%s: exit status %d, want 2; stderr: %s", tc.name, exit, stderr)
			}
			if stdout != "" {
				t.Fatalf("%s: stdout %q, want nothing", tc.name, stdout)
			}
			if !strings.Contains(stderr, "usage:") {
				t.Fatalf("%s: stderr %q, want the usage message", tc.name, stderr)
			}
			checkOutputHasNoPrivateKey(t, stdout+stderr, good.PrivateKeyHex)
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("%s: wrote %v, want no new file", tc.name, entries)
			}
		})
	}

	t.Run("folder does not exist", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing", "ags.json")
		stdout, stderr, exit := runRefusedCommand(t, exec.Command(bin, "ags", path))
		if exit != 1 {
			t.Fatalf("missing folder: exit status %d, want 1; stderr: %s", exit, stderr)
		}
		if stdout != "" {
			t.Fatalf("missing folder: stdout %q, want nothing", stdout)
		}
		folder := filepath.Dir(path)
		if !strings.Contains(stderr, "inspect the folder") || !strings.Contains(stderr, folder) {
			t.Fatalf("missing folder: stderr %q, want the refusal to inspect the folder %s", stderr, folder)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("missing folder: a key was written: %v", err)
		}
		checkOutputHasNoPrivateKey(t, stdout+stderr, good.PrivateKeyHex)
	})

	t.Run("file is already there", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "existing.json")
		if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, exit := runRefusedCommand(t, exec.Command(bin, "ags", path))
		if exit != 1 {
			t.Fatalf("existing file: exit status %d, want 1; stderr: %s", exit, stderr)
		}
		if stdout != "" {
			t.Fatalf("existing file: stdout %q, want nothing", stdout)
		}
		if !strings.Contains(stderr, "create "+path) || !strings.Contains(stderr, "file exists") {
			t.Fatalf("existing file: stderr %q, want the refusal to create %s because it exists", stderr, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "keep" {
			t.Fatalf("existing file holds %q, want %q", data, "keep")
		}
		checkOutputHasNoPrivateKey(t, stdout+stderr, good.PrivateKeyHex)
	})

	t.Run("output to /dev/full", func(t *testing.T) {
		if _, err := os.Stat("/dev/full"); os.IsNotExist(err) {
			t.Skip("/dev/full does not exist on this system")
		} else if err != nil {
			t.Fatal(err)
		}
		full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := full.Close(); err != nil {
				t.Errorf("close /dev/full: %v", err)
			}
		}()
		path := filepath.Join(t.TempDir(), "ags.json")
		cmd := exec.Command(bin, "ags", path)
		var stderr bytes.Buffer
		cmd.Stdout = full
		cmd.Stderr = &stderr
		err = cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("write to /dev/full: %v, want exit status 1; stderr: %s", err, stderr.String())
		}
		t.Logf("write to /dev/full exited %d; stderr=%q", exit.ExitCode(), stderr.String())
		if exit.ExitCode() != 1 {
			t.Fatalf("write to /dev/full: exit status %d, want 1; stderr: %s", exit.ExitCode(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "write the public part") {
			t.Fatalf("write to /dev/full: stderr %q, want the refusal to write the public part", stderr.String())
		}
		checkOutputHasNoPrivateKey(t, stderr.String(), good.PrivateKeyHex)
		if _, err := os.Stat(path); err == nil {
			written := readSigner(t, path)
			checkOutputHasNoPrivateKey(t, stderr.String(), written.PrivateKeyHex)
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	})

	t.Run("write fails after the file is created", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "ags.json")
		script := "ulimit -f 0\nexec \"$1\" ags \"$2\"\n"
		cmd := exec.Command("/bin/sh", "-c", script, "sh", bin, path)
		cmd.Dir = dir
		stdout, stderr, exit := runRefusedCommand(t, cmd)
		if exit != 1 {
			t.Fatalf("ulimit write: exit status %d, want 1; stderr: %s", exit, stderr)
		}
		if stdout != "" {
			t.Fatalf("ulimit write: stdout %q, want nothing", stdout)
		}
		if !strings.Contains(stderr, "write "+path) || !strings.Contains(stderr, "file too large") {
			t.Fatalf("ulimit write: stderr %q, want the refusal of the write to %s", stderr, path)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("ulimit write: part of a key file stays behind: %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("ulimit write: left files %v, want none", entries)
		}
		checkOutputHasNoPrivateKey(t, stdout+stderr, good.PrivateKeyHex)
	})

	t.Run("folder the program may not write to", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root may write a folder whose mode forbids writing")
		}
		dir := filepath.Join(t.TempDir(), "readonly")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Errorf("restore mode of %s: %v", dir, err)
			}
		})
		path := filepath.Join(dir, "ags.json")
		stdout, stderr, exit := runRefusedCommand(t, exec.Command(bin, "ags", path))
		if exit != 1 {
			t.Fatalf("unwritable folder: exit status %d, want 1; stderr: %s", exit, stderr)
		}
		if stdout != "" {
			t.Fatalf("unwritable folder: stdout %q, want nothing", stdout)
		}
		if !strings.Contains(stderr, "create "+path) || !strings.Contains(stderr, "permission denied") {
			t.Fatalf("unwritable folder: stderr %q, want the refusal to create %s", stderr, path)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("unwritable folder: a key was written: %v", err)
		}
		checkOutputHasNoPrivateKey(t, stdout+stderr, good.PrivateKeyHex)
	})
}
