package app_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	esapp "execution-substrate/es/app"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/controlstate/controlstatetest"
	"execution-substrate/es/ownerpolicy"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

// policyHost is a host whose installation database exists, and an owner with
// key files, who runs es policy.
type policyHost struct {
	config, stateDir, folder, installation string
	keys                                   map[string]ownerpolicytest.Key
}

func newPolicyHost(t *testing.T) *policyHost {
	t.Helper()
	h := &policyHost{folder: t.TempDir(), keys: map[string]ownerpolicytest.Key{}}
	h.config, h.stateDir = exampleConfigWithStateDir(t)
	var stdout, stderr bytes.Buffer
	if code := esapp.RunState([]string{"init", "-config", h.config, "-highest-egs-revision", "0"}, &stdout, &stderr); code != 0 {
		t.Fatalf("es state init: %s", stderr.String())
	}
	// The line gives the whole ID, which revision 1 names.
	match := regexp.MustCompile(`^es state init: installation ([0-9a-f]{64}), `).FindStringSubmatch(stdout.String())
	if match == nil {
		t.Fatalf("es state init printed no installation ID: %q", stdout.String())
	}
	h.installation = match[1]
	for name, role := range map[string]string{"desk": "everyday", "bag": "everyday", "safe": "spare", "later": "spare"} {
		h.addKey(t, name, role)
	}
	h.write(t, "rules", ownerpolicytest.PermitEverything)
	h.write(t, "narrow", ownerpolicytest.Rule("runs", "", "run"))
	return h
}

func (h *policyHost) path(name string) string { return filepath.Join(h.folder, name) }

func (h *policyHost) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(h.path(name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *policyHost) addKey(t *testing.T, name, role string) {
	t.Helper()
	key := ownerpolicytest.NewKey(t, name, role)
	h.keys[name] = key
	encoded, err := x509.MarshalPKIXPublicKey(&key.Private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, name+".pem", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded})))
}

func (h *policyHost) ownerKeys(names ...string) []string {
	var args []string
	for _, name := range names {
		args = append(args, "-owner-key", h.keys[name].Role+":"+name+":"+h.path(name+".pem"))
	}
	return args
}

func (h *policyHost) trusted(names ...string) []string {
	var args []string
	for _, name := range names {
		args = append(args, "-trust-owner-key", h.keys[name].Fingerprint())
	}
	return args
}

func runPolicy(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = esapp.RunPolicy(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// draft runs es policy draft and keeps its output in the file name.
func (h *policyHost) draft(t *testing.T, name string, args ...string) {
	t.Helper()
	code, stdout, stderr := runPolicy(append([]string{"draft"}, args...)...)
	if code != 0 {
		t.Fatalf("es policy draft %q: exit %d, %s", args, code, stderr)
	}
	h.write(t, name, stdout)
}

func (h *policyHost) draftFirst(t *testing.T) {
	t.Helper()
	h.draft(t, "policy-1", append([]string{"-installation", h.installation, "-rules", h.path("rules")}, h.ownerKeys("desk", "bag", "safe")...)...)
}

// sign signs the policy file as each <name>:<role> says and returns the
// -signature arguments.
func (h *policyHost) sign(t *testing.T, policy string, signers ...string) []string {
	t.Helper()
	document, err := os.ReadFile(h.path(policy))
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	for _, signer := range signers {
		name, role, _ := strings.Cut(signer, ":")
		file := policy + "." + name + "." + role + ".sig"
		h.write(t, file, string(h.keys[name].Sign(t, document, role).Signature))
		args = append(args, "-signature", role+":"+h.path(file))
	}
	return args
}

func (h *policyHost) install(policy string, args ...string) (code int, stdout, stderr string) {
	return runPolicy(append([]string{"install", "-config", h.config, "-policy", h.path(policy)}, args...)...)
}

func (h *policyHost) installFirst(t *testing.T) {
	t.Helper()
	h.draftFirst(t)
	if code, _, stderr := h.install("policy-1", append(h.sign(t, "policy-1", "desk:new", "bag:new", "safe:new"), h.trusted("desk", "bag", "safe")...)...); code != 0 {
		t.Fatalf("install revision 1: %s", stderr)
	}
}

func (h *policyHost) requireNewest(t *testing.T, policy string, revision, floor int64) {
	t.Helper()
	want, err := os.ReadFile(h.path(policy))
	if err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runPolicy("show", "-config", h.config); code != 0 || stdout != string(want) {
		t.Fatalf("es policy show: exit %d, %q\n%s", code, stderr, stdout)
	}
	database, err := controlstate.Open(context.Background(), h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	chain, err := controlstate.OwnerPolicyChain(context.Background(), database)
	if err != nil {
		t.Fatal(err)
	}
	if current, document, ok := chain.Current(); !ok || current.Revision != revision || !bytes.Equal(document, want) {
		t.Fatalf("the newest revision is %d (%v)", current.Revision, ok)
	}
	if held, err := database.Floor(context.Background(), controlstate.FloorOwnerPolicy); err != nil || held.Value != floor {
		t.Fatalf("the policy floor is %+v (%v), want %d", held, err, floor)
	}
}

// The owner drafts, signs and installs revision 1, then changes the rules
// with one everyday key, then the keys with two present ones and the new one.
func TestTheOwnerInstallsAndChangesThePolicy(t *testing.T) {
	h := newPolicyHost(t)
	h.installFirst(t)
	h.requireNewest(t, "policy-1", 1, 1)

	h.draft(t, "policy-2", "-previous", h.path("policy-1"), "-rules", h.path("narrow"))
	code, stdout, stderr := h.install("policy-2", h.sign(t, "policy-2", "bag:everyday")...)
	if code != 0 || stderr != "" || !strings.HasPrefix(stdout, "es policy install: installed revision 2 of the owner policy of installation "+h.installation+", digest sha256:") ||
		!strings.Contains(stdout, "bag (everyday) "+h.keys["bag"].Fingerprint()) ||
		!strings.HasSuffix(stdout, ", in "+h.stateDir+"; start ES to put it in force, and check that its log names this revision and digest; keep the policy file, its signatures and the number 2 in your record off this host\n") {
		t.Fatalf("install revision 2: exit %d, %q %q", code, stdout, stderr)
	}
	h.requireNewest(t, "policy-2", 2, 2)

	h.draft(t, "policy-3", append([]string{"-previous", h.path("policy-2")}, h.ownerKeys("bag", "safe", "later")...)...)
	if code, _, stderr := h.install("policy-3", h.sign(t, "policy-3", "desk:everyday", "safe:spare", "later:new")...); code != 0 {
		t.Fatalf("install revision 3: %s", stderr)
	}
	h.requireNewest(t, "policy-3", 3, 3)

	// An older revision can be read, and is said to be out of force.
	first, err := os.ReadFile(h.path("policy-1"))
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runPolicy("show", "-config", h.config, "-revision", "1")
	if code != 0 || stdout != string(first) || !strings.Contains(stderr, "es policy show: revision 1 of the owner policy") || !strings.HasSuffix(stderr, "not in force: the newest one installed is 3\n") {
		t.Fatalf("show revision 1: exit %d, %q", code, stderr)
	}
	if code, _, stderr = runPolicy("show", "-config", h.config, "-revision", "3"); code != 0 || !strings.HasSuffix(stderr, "; the newest one installed, and this ES takes it\n") {
		t.Fatalf("show revision 3: exit %d, %q", code, stderr)
	}
	if code, stdout, stderr = runPolicy("show", "-config", h.config, "-revision", "4"); code != 1 || stdout != "" || stderr != "es policy show: revision 4 is not installed: the newest is 3\n" {
		t.Fatalf("show revision 4: exit %d, %q", code, stderr)
	}
}

// openssl, a tool that knows nothing of ES, makes the keys, signs what es
// policy signing-input prints and gives the fingerprints. It stands for the tool of a hardware key.
func TestAToolThatKnowsNothingOfESSignsAPolicy(t *testing.T) {
	h := newPolicyHost(t)
	openssl := func(stdin string, args ...string) string {
		t.Helper()
		command := exec.Command("openssl", args...)
		command.Stdin = strings.NewReader(stdin)
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		if err := command.Run(); err != nil {
			t.Fatalf("openssl %q: %v\n%s", args, err, stderr.String())
		}
		return stdout.String()
	}
	draft := []string{"-installation", h.installation, "-rules", h.path("rules")}
	for _, key := range []string{"everyday:one", "everyday:two", "spare:three"} {
		_, name, _ := strings.Cut(key, ":")
		openssl("", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", h.path(name+".key"))
		openssl("", "pkey", "-in", h.path(name+".key"), "-pubout", "-out", h.path(name+".pub"))
		draft = append(draft, "-owner-key", key+":"+h.path(name+".pub"))
	}
	h.draft(t, "policy", draft...)
	code, input, stderr := runPolicy("signing-input", "-policy", h.path("policy"), "-role", "new")
	if code != 0 || !strings.Contains(stderr, ": sign these bytes with ECDSA P-384 over their SHA-384, for revision 1 with the digest sha256:") || !strings.HasSuffix(stderr, " and 1 rules\n") {
		t.Fatalf("es policy signing-input: exit %d, %s", code, stderr)
	}
	names := []string{"one", "two", "three"}
	signatures := func(hash string) (args []string) {
		for _, name := range names {
			h.write(t, name+".sig", openssl(input, "dgst", hash, "-sign", h.path(name+".key")))
			args = append(args, "-signature", "new:"+h.path(name+".sig"))
		}
		return args
	}
	// The refusal without the fingerprints gives what the owner compares with
	// the ones of their own tool.
	code, _, stderr = h.install("policy", signatures("-sha384")...)
	var trusted []string
	for _, name := range names {
		der := openssl("", "pkey", "-pubin", "-in", h.path(name+".pub"), "-outform", "DER")
		hash, _, _ := strings.Cut(openssl(der, "dgst", "-sha256", "-r"), " ")
		trusted = append(trusted, "-trust-owner-key", "sha256:"+hash)
		if code != 1 || !strings.Contains(stderr, "sha256:"+hash) {
			t.Fatalf("install without the fingerprints: exit %d, %s; want the one of %s, %s", code, stderr, name, hash)
		}
	}
	// The same keys over the SHA-256 of the same bytes make another algorithm.
	if code, _, stderr := h.install("policy", append(signatures("-sha256"), trusted...)...); code != 1 || !strings.Contains(stderr, "the signature in the role new is of none of the keys that may sign revision 1 in that role") {
		t.Fatalf("install with signatures over the SHA-256: exit %d, %s", code, stderr)
	}
	if code, _, stderr := h.install("policy", append(signatures("-sha384"), trusted...)...); code != 0 {
		t.Fatalf("install: %s", stderr)
	}
	h.requireNewest(t, "policy", 1, 1)
}

// Revision 1 needs the fingerprint of each of its keys and no other, because
// nothing before it says whose the keys are.
func TestRevisionOneNeedsTheFingerprintOfEachKey(t *testing.T) {
	h := newPolicyHost(t)
	h.draftFirst(t)
	signatures := h.sign(t, "policy-1", "desk:new", "bag:new", "safe:new")
	for name, trusted := range map[string][]string{
		"none":          nil,
		"one missing":   h.trusted("desk", "bag"),
		"one more":      h.trusted("desk", "bag", "safe", "later"),
		"another key's": h.trusted("desk", "bag", "later"),
		"one twice":     h.trusted("desk", "bag", "bag"),
	} {
		code, stdout, stderr := h.install("policy-1", append(trusted, signatures...)...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "es policy install: revision 1 decides whose signatures ES trusts from then on") ||
			!strings.Contains(stderr, "safe (spare) "+h.keys["safe"].Fingerprint()) || strings.Count(stderr, "\n") != 1 {
			t.Fatalf("%s: exit %d, %q", name, code, stderr)
		}
	}
	if code, _, stderr := runPolicy("show", "-config", h.config); code != 1 || stderr != "es policy show: no owner policy is installed: make revision 1 with es policy draft -installation "+h.installation+"\n" {
		t.Fatalf("a refused install left a policy: exit %d, %q", code, stderr)
	}
	h.installFirst(t)
	h.draft(t, "policy-2", "-previous", h.path("policy-1"), "-rules", h.path("narrow"))
	if code, _, stderr := h.install("policy-2", append(h.sign(t, "policy-2", "desk:everyday"), h.trusted("desk")...)...); code != 1 || !strings.Contains(stderr, "-trust-owner-key is only for revision 1") {
		t.Fatalf("revision 2 with a fingerprint: exit %d, %q", code, stderr)
	}
}

// What es policy install refuses changes nothing.
func TestARefusedInstallChangesNothing(t *testing.T) {
	h := newPolicyHost(t)
	h.installFirst(t)
	h.draft(t, "policy-2", "-previous", h.path("policy-1"), "-rules", h.path("narrow"))
	good := h.sign(t, "policy-2", "desk:everyday")
	altered, err := os.ReadFile(h.path("policy-2"))
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, "altered", strings.Replace(string(altered), `@id(\"runs\")`, `@id(\"hers\")`, 1))
	// Signed, but ES cannot decide by it: es policy draft would not write it.
	decoded, err := ownerpolicy.Decode(altered)
	if err != nil {
		t.Fatal(err)
	}
	decoded.Rules = "permit (principal, action, resource);"
	h.write(t, "unusable", string(ownerpolicytest.Encode(t, decoded)))
	h.write(t, "long.sig", strings.Repeat("x", ownerpolicy.MaxSignatureBytes+1))
	h.write(t, "long", strings.Repeat(" ", ownerpolicy.MaxDocumentBytes+1))
	for name, c := range map[string]struct {
		policy string
		args   []string
		want   string
	}{
		"another text under the signature": {"altered", good, "is of none of the keys that may sign revision 2 in that role"},
		"a signature of another role":      {"policy-2", h.sign(t, "policy-2", "desk:new"), "is of none of the keys"},
		"a spare's signature alone":        {"policy-2", h.sign(t, "policy-2", "safe:spare"), "keys with the role everyday sign it"},
		"a signature that is too long":     {"policy-2", []string{"-signature", "everyday:" + h.path("long.sig")}, "is longer than 104 bytes"},
		"a missing signature file":         {"policy-2", []string{"-signature", "everyday:" + h.path("none")}, "-signature: open "},
		"a missing policy file":            {"none", good, "-policy: open "},
		"a policy file that is too long":   {"long", good, "-policy: "},
		"rules that ES does not take":      {"unusable", h.sign(t, "unusable", "desk:everyday"), "revision 2 of the owner policy: rule 1, on line 1, needs its own @id"},
		"the revision installed already":   {"policy-1", h.sign(t, "policy-1", "desk:new"), "revision 1 of the owner policy is installed already"},
	} {
		code, stdout, stderr := h.install(c.policy, c.args...)
		if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "es policy install: ") || !strings.Contains(stderr, c.want) || strings.Count(stderr, "\n") != 1 {
			t.Fatalf("%s: exit %d, %q, want %q", name, code, stderr, c.want)
		}
		h.requireNewest(t, "policy-1", 1, 1)
	}
	database, err := controlstate.Open(context.Background(), h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{append([]string{"install", "-config", h.config, "-policy", h.path("policy-2")}, good...), {"show", "-config", h.config}} {
		if code, _, stderr := runPolicy(args...); code != 1 || !strings.Contains(stderr, "stop ES first") {
			t.Fatalf("es policy %s while ES runs: exit %d, %q", args[0], code, stderr)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := h.install("policy-2", good...); code != 0 {
		t.Fatalf("the good install: %s", stderr)
	}
}

// A stored revision that its signatures do not cover stops both commands: the
// one installs nothing after it, and the other does not show it as the owner's.
func TestPolicyCommandsRefuseARevisionThatNobodySigned(t *testing.T) {
	h := newPolicyHost(t)
	h.draftFirst(t)
	document, err := os.ReadFile(h.path("policy-1"))
	if err != nil {
		t.Fatal(err)
	}
	database, err := controlstate.Open(context.Background(), h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AddOwnerPolicy(context.Background(), controlstate.OwnerPolicyRevision{Revision: 1, Document: document, Signatures: []byte("[]")}, ownerpolicy.Digest(document)); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	h.draft(t, "policy-2", "-previous", h.path("policy-1"), "-rules", h.path("narrow"))
	for _, args := range [][]string{
		append([]string{"install", "-config", h.config, "-policy", h.path("policy-2")}, h.sign(t, "policy-2", "desk:everyday")...),
		{"show", "-config", h.config},
	} {
		if code, stdout, stderr := runPolicy(args...); code != 1 || stdout != "" || !strings.Contains(stderr, "revision 1 of the owner policy: the policy adds 3 owner keys, and 0 of them signed it") {
			t.Fatalf("es policy %s: exit %d, %q %q", args[0], code, stdout, stderr)
		}
	}
}

// Beside a running ES, which holds the installation database, the commands
// that need it say to stop ES and do nothing.
func TestPolicyCommandsSayToStopES(t *testing.T) {
	h := newPolicyHost(t)
	h.draftFirst(t)
	install := append(append([]string{"install", "-config", h.config, "-policy", h.path("policy-1")}, h.sign(t, "policy-1", "desk:new", "bag:new", "safe:new")...), h.trusted("desk", "bag", "safe")...)
	database, err := controlstate.Open(context.Background(), h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{install, {"show", "-config", h.config}} {
		code, stdout, stderr := runPolicy(args...)
		if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "es policy "+args[0]+": open the installation database in "+h.stateDir+": ") || !strings.HasSuffix(stderr, ": stop ES first\n") {
			t.Errorf("es policy %s beside a running ES: exit %d, %q %q", args[0], code, stdout, stderr)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runPolicy(install...); code != 0 {
		t.Fatalf("install once ES is stopped: exit %d, %q", code, stderr)
	}
}

// On a host from before the owner policy, the commands that the owner needs
// before the first install leave the database to the older ES.
func TestOnlyTheFirstInstallChangesTheDatabaseOfAnOlderES(t *testing.T) {
	for _, format := range []int64{1, 2, 3} {
		t.Run(fmt.Sprint("format ", format), func(t *testing.T) {
			h := newPolicyHost(t)
			database := filepath.Join(h.stateDir, controlstate.FileName)
			if err := os.Remove(database); err != nil {
				t.Fatal(err)
			}
			controlstatetest.Write(t, database, format)
			h.installation = controlstatetest.InstallationID
			older := h.copyDatabase(t)

			if code, stdout, stderr := runPolicy("show", "-config", h.config); code != 1 || stdout != "" ||
				stderr != "es policy show: no owner policy is installed: make revision 1 with es policy draft -installation "+h.installation+"\n" {
				t.Fatalf("es policy show: exit %d, %q %q", code, stdout, stderr)
			}
			var stdout, stderr bytes.Buffer
			if code := esapp.RunDecisions([]string{"export", "-config", h.config}, &stdout, &stderr); code != 0 || strings.Count(stdout.String(), "\n") != int(format)-1 {
				t.Fatalf("es decisions export: exit %d, %q %q", code, stdout.String(), stderr.String())
			}
			h.draftFirst(t)
			signed := h.sign(t, "policy-1", "desk:new", "bag:new", "safe:new")
			if code, _, stderr := h.install("policy-1", append(signed, h.trusted("desk", "bag")...)...); code != 1 || !strings.Contains(stderr, "-trust-owner-key") {
				t.Fatalf("an install without a fingerprint: exit %d, %q", code, stderr)
			}
			if !bytes.Equal(h.copyDatabase(t), older) {
				t.Fatal("the database of the older ES changed before the first install")
			}
			h.installFirst(t)
			h.requireNewest(t, "policy-1", 1, 1)

			// The way back is the copy, with the restore rule.
			if code, _, stderr := h.restore(t, older, "0", ""); code != 0 {
				t.Fatalf("restore the copy: exit %d, %q", code, stderr)
			}
			if held := binary.BigEndian.Uint32(h.copyDatabase(t)[60:]); int64(held) != format {
				t.Fatalf("a restore without a policy left format %d", held)
			}
		})
	}
}

// digest is the digest of a policy file, as the owner's record holds it.
func (h *policyHost) digest(t *testing.T, policy string) string {
	t.Helper()
	document, err := os.ReadFile(h.path(policy))
	if err != nil {
		t.Fatal(err)
	}
	return controlstate.DigestText(ownerpolicy.Digest(document))
}

// restore puts the installation database back as it was in copied, unless that
// is nil, and runs es state mark-restored with what the owner's record says.
func (h *policyHost) restore(t *testing.T, copied []byte, revision, digest string) (code int, stdout, stderr string) {
	t.Helper()
	if copied != nil {
		if err := os.WriteFile(filepath.Join(h.stateDir, controlstate.FileName), copied, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"mark-restored", "-config", h.config, "-highest-egs-revision", "0", "-highest-policy-revision", revision}
	if digest != "" {
		args = append(args, "-policy-digest", digest)
	}
	var out, errOut bytes.Buffer
	code = esapp.RunState(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func (h *policyHost) copyDatabase(t *testing.T) []byte {
	t.Helper()
	files, err := os.ReadDir(h.stateDir)
	if err != nil || len(files) != 1 {
		t.Fatalf("state.dir holds %d files (%v), and the test copies one", len(files), err)
	}
	copied, err := os.ReadFile(filepath.Join(h.stateDir, controlstate.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return copied
}

// After a restore of an older copy, the owner installs the missing revisions
// again, and the tool says when ES can start. Revisions 2 and 3 had rules that
// this ES no longer takes. They are stored all the same, for revision 4.
func TestARestoredHostGetsItsRevisionsBack(t *testing.T) {
	h := newPolicyHost(t)
	h.installFirst(t)
	document, err := os.ReadFile(h.path("policy-1"))
	if err != nil {
		t.Fatal(err)
	}
	old, err := ownerpolicy.Decode(document)
	if err != nil {
		t.Fatal(err)
	}
	old.Revision, old.Previous, old.Rules = 2, h.digest(t, "policy-1"), "retired syntax"
	h.write(t, "policy-2", string(ownerpolicytest.Encode(t, old)))
	old.Revision, old.Previous = 3, h.digest(t, "policy-2")
	h.write(t, "policy-3", string(ownerpolicytest.Encode(t, old)))
	if code, _, stderr := h.restore(t, nil, "3", h.digest(t, "policy-3")); code != 0 {
		t.Fatal(stderr)
	}
	h.requireNewest(t, "policy-1", 1, 3)
	if _, _, text := runPolicy("show", "-config", h.config); !strings.HasSuffix(text, "; the newest one installed, but this ES does not start under it: the newest owner policy in state.dir "+h.stateDir+
		" is revision 1, and this installation has had revision 3: install the revisions after 1 again with es policy install\n") {
		t.Fatalf("es policy show: %q", text)
	}
	code, line, text := h.install("policy-2", h.sign(t, "policy-2", "desk:everyday")...)
	if code != 0 || !strings.Contains(line, "; ES starts only under revision 3 or a later one: install revision 3 next; ") {
		t.Fatalf("install revision 2: exit %d, %q %q", code, line, text)
	}
	code, line, text = h.install("policy-3", h.sign(t, "policy-3", "desk:everyday")...)
	if code != 0 || !strings.Contains(line, "; this ES does not start under it (revision 3 of the owner policy: the rules are not Cedar: ") || !strings.Contains(line, "): install a revision 4 that it takes; ") {
		t.Fatalf("install revision 3: exit %d, %q %q", code, line, text)
	}
	if code, printed, text := runPolicy("show", "-config", h.config); code != 0 || printed == "" || strings.Contains(text, "and this ES takes it") ||
		!strings.Contains(text, "; the newest one installed, but this ES does not start under it: the owner policy in state.dir "+h.stateDir+": revision 3 of the owner policy: the rules are not Cedar: ") ||
		!strings.HasSuffix(text, ": install a revision that this ES takes with es policy install\n") {
		t.Fatalf("es policy show of revision 3: exit %d, %q", code, text)
	}
	// Revision 4 is new, so it has to have rules that ES takes.
	old.Revision, old.Previous = 4, h.digest(t, "policy-3")
	h.write(t, "unusable", string(ownerpolicytest.Encode(t, old)))
	if code, _, text := h.install("unusable", h.sign(t, "unusable", "desk:everyday")...); code != 1 || !strings.Contains(text, "revision 4 of the owner policy: the rules are not Cedar") {
		t.Fatalf("install rules for revision 4 that ES does not take: exit %d, %q", code, text)
	}
	h.draft(t, "policy-4", "-previous", h.path("policy-3"), "-rules", h.path("narrow"))
	if code, line, text := h.install("policy-4", h.sign(t, "policy-4", "desk:everyday")...); code != 0 || !strings.Contains(line, "; start ES to put it in force, ") {
		t.Fatalf("install revision 4: exit %d, %q %q", code, line, text)
	}
	h.requireNewest(t, "policy-4", 4, 4)
	if code, _, text := runPolicy("show", "-config", h.config); code != 0 || !strings.HasSuffix(text, "; the newest one installed, and this ES takes it\n") {
		t.Fatalf("es policy show of revision 4: exit %d, %q", code, text)
	}
}

// A copy from before the first policy, or a new database, can be told that the
// installation has had policies. A new revision 1 would not fit there, so es
// policy show does not ask for one.
func TestShowAsksForTheRecordedRevisionsAfterARestoreWithoutAPolicy(t *testing.T) {
	h := newPolicyHost(t)
	h.draftFirst(t)
	if code, _, stderr := h.restore(t, nil, "1", h.digest(t, "policy-1")); code != 0 {
		t.Fatal(stderr)
	}
	want := "es policy show: no owner policy is installed, and installation " + h.installation +
		" has had revision 1: install its revisions from 1 on again, from the owner's record, with es policy install\n"
	if code, printed, text := runPolicy("show", "-config", h.config); code != 1 || printed != "" || text != want {
		t.Fatalf("es policy show: exit %d, %q %q, want %q", code, printed, text, want)
	}
	if code, _, text := h.install("policy-1", append(h.sign(t, "policy-1", "desk:new", "bag:new", "safe:new"), h.trusted("desk", "bag", "safe")...)...); code != 0 {
		t.Fatalf("install the recorded revision 1: exit %d, %q", code, text)
	}
	h.requireNewest(t, "policy-1", 1, 1)
}

// F2 of red-team 01 of ES #281. The key desk was stolen, and revision 2 took it
// out. In a copy of the database from before that, desk still counts, so its
// signature under another revision 2 is good. The digest from the owner's
// record is what refuses that one.
func TestAfterARestoreAKeyThatWasTakenOutBringsNothingIn(t *testing.T) {
	h := newPolicyHost(t)
	h.installFirst(t)
	before := h.copyDatabase(t)
	h.draft(t, "policy-2", append([]string{"-previous", h.path("policy-1")}, h.ownerKeys("bag", "safe", "later")...)...)
	signed := h.sign(t, "policy-2", "bag:everyday", "safe:spare", "later:new")
	if code, _, stderr := h.install("policy-2", signed...); code != 0 {
		t.Fatalf("install revision 2: %s", stderr)
	}
	h.draft(t, "stolen-3", "-previous", h.path("policy-2"), "-rules", h.path("narrow"))
	if code, _, stderr := h.install("stolen-3", h.sign(t, "stolen-3", "desk:everyday")...); code != 1 || !strings.Contains(stderr, "of none of the keys that may sign revision 3 in that role") {
		t.Fatalf("a key that revision 2 took out: exit %d, %q", code, stderr)
	}

	// A copy that is not what the record says is not restored.
	h.draft(t, "stolen-2", "-previous", h.path("policy-1"), "-rules", h.path("narrow"))
	for _, c := range []struct{ revision, digest, held string }{
		{"2", h.digest(t, "stolen-2"), h.digest(t, "policy-2")},
		{"1", h.digest(t, "stolen-2"), h.digest(t, "policy-1")},
	} {
		want := "es state mark-restored: mark the installation database in " + h.stateDir + " as restored: its revision " + c.revision + " of the owner policy has the digest " + c.held + ", not the given " + c.digest +
			"; fix this and run es state mark-restored again before you start ES\n"
		if code, stdout, stderr := h.restore(t, nil, c.revision, c.digest); code != 1 || stdout != "" || stderr != want {
			t.Fatalf("restore a database with another revision %s: exit %d, %q %q, want %q", c.revision, code, stdout, stderr, want)
		}
	}
	h.requireNewest(t, "policy-2", 2, 2)

	if code, _, stderr := h.restore(t, before, "2", h.digest(t, "policy-2")); code != 0 {
		t.Fatal(stderr)
	}
	want := "es policy install: this revision 2 has the digest " + h.digest(t, "stolen-2") + ", and es state mark-restored was given " + h.digest(t, "policy-2") +
		" for it: install the file from your record that has that digest\n"
	if code, stdout, stderr := h.install("stolen-2", h.sign(t, "stolen-2", "desk:everyday")...); code != 1 || stdout != "" || stderr != want {
		t.Fatalf("another revision 2 after the restore: exit %d, %q %q, want %q", code, stdout, stderr, want)
	}
	h.requireNewest(t, "policy-1", 1, 2)
	if code, line, stderr := h.install("policy-2", signed...); code != 0 || !strings.Contains(line, "; start ES to put it in force, ") {
		t.Fatalf("the owner's revision 2 after the restore: exit %d, %q %q", code, line, stderr)
	}
	h.requireNewest(t, "policy-2", 2, 2)
}

// failingDatabase is an installation database whose disk fails.
type failingDatabase struct {
	controlstate.Database
	floor, add, list error
	// lists is how often the revisions can be read before list ends a read.
	lists int
	// changeFloor is what someone did to the stored floor outside ES.
	changeFloor func(*controlstate.Floor)
}

func (d *failingDatabase) OwnerPolicyRevisions(ctx context.Context, visit func(controlstate.OwnerPolicyRevision) error) error {
	if d.lists--; d.lists < 0 && d.list != nil {
		return d.list
	}
	return d.Database.OwnerPolicyRevisions(ctx, visit)
}

func (d *failingDatabase) Floor(ctx context.Context, name controlstate.FloorName) (controlstate.Floor, error) {
	if d.floor != nil {
		return controlstate.Floor{}, d.floor
	}
	floor, err := d.Database.Floor(ctx, name)
	if d.changeFloor != nil {
		d.changeFloor(&floor)
	}
	return floor, err
}

func (d *failingDatabase) AddOwnerPolicy(ctx context.Context, next controlstate.OwnerPolicyRevision, digest [32]byte) error {
	if d.add != nil {
		return d.add
	}
	return d.Database.AddOwnerPolicy(ctx, next, digest)
}

// When a revision was not stored, or may not have been, es policy install
// says so and never that it is installed.
func TestInstallSaysWhenARevisionWasNotStored(t *testing.T) {
	h := newPolicyHost(t)
	h.installFirst(t)
	h.draft(t, "policy-2", "-previous", h.path("policy-1"), "-rules", h.path("narrow"))
	document, err := os.ReadFile(h.path("policy-2"))
	if err != nil {
		t.Fatal(err)
	}
	h.sign(t, "policy-2", "desk:everyday")
	database, err := controlstate.Open(context.Background(), h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	disk := errors.New("disk I/O error")
	gone := fmt.Errorf("%w: nothing is there now", controlstate.ErrReplaced)
	for want, failing := range map[string]failingDatabase{
		"disk I/O error": {floor: disk},
		"store revision 2: " + gone.Error() + "; nothing was installed": {add: gone},
		"store revision 2: the write was stored, but " + gone.Error() + "; find out what changed at that path, then run es policy show to see which revision ES starts under": {add: fmt.Errorf("%w, but %w", controlstate.ErrStoredUnconfirmed, gone)},
		"store revision 2: disk I/O error; nothing was installed":                                                                {add: disk},
		"store revision 2: " + controlstate.ErrCommitUnknown.Error() + ": run es policy show to see which revision is installed": {add: controlstate.ErrCommitUnknown},
	} {
		failing.Database = database
		if line, err := esapp.InstallPolicyInto(&failing, h.stateDir, document, "everyday", h.path("policy-2.desk.everyday.sig")); line != "" || err == nil || err.Error() != want {
			t.Fatalf("installed with %+v: %q, %v, want %q", failing, line, err, want)
		}
	}
	if line, err := esapp.InstallPolicyInto(&failingDatabase{Database: database}, h.stateDir, document, "everyday", h.path("policy-2.desk.everyday.sig")); err != nil || !strings.HasPrefix(line, "es policy install: installed revision 2 ") {
		t.Fatalf("control: installed with a good disk: %q, %v", line, err)
	}
}

// es policy show prints nothing about a policy it could not read whole.
func TestShowSaysWhenTheDatabaseCannotBeRead(t *testing.T) {
	h := newPolicyHost(t)
	disk := errors.New("disk I/O error")
	show := func(failing failingDatabase) (string, error) {
		database, err := controlstate.Open(context.Background(), h.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer database.Close()
		failing.Database = database
		var stdout, stderr strings.Builder
		err = esapp.ShowPolicyOf(&failing, h.stateDir, 0, &stdout, &stderr)
		return stdout.String() + stderr.String(), err
	}
	h.installFirst(t)
	for name, failing := range map[string]failingDatabase{"the first read": {list: disk}, "the second read": {list: disk, lists: 1}, "the floor": {floor: disk}} {
		if printed, err := show(failing); printed != "" || !errors.Is(err, disk) {
			t.Fatalf("%s fails: %q, %v", name, printed, err)
		}
	}
	if printed, err := show(failingDatabase{}); err != nil || !strings.Contains(printed, "es policy show: revision 1 ") {
		t.Fatalf("control: a good disk: %q, %v", printed, err)
	}
	// A start of ES refuses a policy that the floor does not name, so show does
	// not say that this ES takes it.
	digest := h.digest(t, "policy-1")
	damaged := "; the newest one installed, but this ES does not start under it: the installation database is damaged: the owner policy in state.dir " + h.stateDir +
		" is revision 1 with the digest " + digest + ", and its floor names revision "
	for want, change := range map[string]func(*controlstate.Floor){
		damaged + "1 with the digest sha256:":          func(floor *controlstate.Floor) { floor.Digest[0] ^= 1 },
		damaged + "0 with the digest " + digest + "\n": func(floor *controlstate.Floor) { floor.Value = 0 },
	} {
		if printed, err := show(failingDatabase{changeFloor: change}); err != nil || !strings.Contains(printed, want) || strings.Contains(printed, "and this ES takes it") {
			t.Fatalf("a changed floor: %q, %v, want %q", printed, err, want)
		}
	}
}

// The Remote Alpha deployment takes it from the open files of es.service that
// this ES runs on the installation database, which no ES does without an owner
// policy (check_owner_policy in scripts/internal/remote_alpha_deploy_es_binaries.sh).
func TestARunningESHasItsInstallationDatabaseOpen(t *testing.T) {
	stack := startStack(t, stackOptions{})
	var database syscall.Stat_t
	if err := syscall.Stat(filepath.Join(stack.stateDir, controlstate.FileName), &database); err != nil {
		t.Fatal(err)
	}
	open := func() bool {
		for fd := range 1024 {
			var file syscall.Stat_t
			if syscall.Fstat(fd, &file) == nil && file.Dev == database.Dev && file.Ino == database.Ino {
				return true
			}
		}
		return false
	}
	if !open() {
		t.Fatal("a running ES does not have its installation database open")
	}
	stack.stopES(t)
	if open() {
		t.Fatal("control: ES has stopped, and its installation database is still open")
	}
}

// es policy draft refuses what ES would refuse, before anyone signs it.
func TestDraftRefusesWhatESWouldRefuse(t *testing.T) {
	h := newPolicyHost(t)
	h.draftFirst(t)
	h.write(t, "forbid", `@id("no") forbid (principal, action == ES::Action::"run", resource);`)
	h.write(t, "long", strings.Repeat(" ", ownerpolicy.MaxRulesBytes+1))
	private, err := x509.MarshalPKCS8PrivateKey(h.keys["desk"].Private)
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, "private.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})))
	h.write(t, "broken.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")})))
	desk, err := os.ReadFile(h.path("desk.pem"))
	if err != nil {
		t.Fatal(err)
	}
	safe, err := os.ReadFile(h.path("safe.pem"))
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, "two.pem", string(desk)+string(desk))
	// pem.Decode reads the key of the safe in each of these files but the last
	// two, and says nothing of the rest.
	const begin, end = "-----BEGIN PUBLIC KEY-----\n", "-----END PUBLIC KEY-----\n"
	for name, content := range map[string]string{
		"damaged body":      begin + "*" + strings.TrimPrefix(string(desk), begin) + string(safe),
		"damaged begin":     string(desk[1:]) + string(safe),
		"damaged end":       strings.TrimSuffix(string(desk), end) + "\n" + string(safe),
		"another block":     begin + "*\n-----END PUBLIC KEY-----\n" + string(safe),
		"text before":       "the key of the safe\n" + string(safe),
		"a header":          begin + "Comment: the key of the desk\n\n" + strings.TrimPrefix(string(safe), begin),
		"text after":        string(safe) + "the key of the safe\n",
		"a damaged key":     begin + "*" + strings.TrimPrefix(string(safe), begin),
		"a damaged key too": string(safe) + begin + "*" + strings.TrimPrefix(string(desk), begin),
	} {
		h.write(t, name+".pem", content)
	}
	_, ed25519 := exampleEd25519PublicKey(t)
	h.write(t, "ed25519.pem", ed25519)
	first := append([]string{"-installation", h.installation, "-rules", h.path("rules")}, h.ownerKeys("desk", "bag")...)
	withKey := func(key string) []string { return append(first[:6:6], "-owner-key", key) }
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"nothing", nil, 2, "give -installation for revision 1, or -previous for a later one"},
		{"both", append(first[:len(first):len(first)], "-previous", h.path("policy-1")), 2, "give -installation for revision 1, or -previous for a later one"},
		{"no rules", append([]string{"-installation", h.installation}, h.ownerKeys("desk", "bag")...), 2, "revision 1 needs -rules, and -owner-key"},
		{"no keys", first[:4:4], 2, "revision 1 needs -rules, and -owner-key"},
		{"no change", []string{"-previous", h.path("policy-1")}, 2, "a revision changes either the rules"},
		{"two changes", append([]string{"-previous", h.path("policy-1"), "-rules", h.path("rules")}, h.ownerKeys("desk", "bag")...), 2, "a revision changes either the rules"},
		{"a missing rules file", []string{"-previous", h.path("policy-1"), "-rules", h.path("none")}, 1, "-rules: open "},
		{"rules over the limit", []string{"-previous", h.path("policy-1"), "-rules", h.path("long")}, 1, "is longer than 131072 bytes"},
		{"a forbid", []string{"-previous", h.path("policy-1"), "-rules", h.path("forbid")}, 1, "rule no is a forbid"},
		{"a missing policy file", []string{"-previous", h.path("none"), "-rules", h.path("rules")}, 1, "-previous: open "},
		{"a policy file that is none", []string{"-previous", h.path("rules"), "-rules", h.path("rules")}, 1, "is not a policy document"},
		{"a wrong installation", append([]string{"-installation", h.installation[:16], "-rules", h.path("rules")}, h.ownerKeys("desk", "bag")...), 1, "is not an installation ID"},
		{"one key", first[:6:6], 1, "names 1 owner keys, and it needs 2 to 8"},
		{"a key without a file", withKey("spare:name"), 1, "write it as <role>:<name>:<public key file>"},
		{"a key with a missing file", withKey("spare:name:" + h.path("none")), 1, "no such file"},
		{"a key in no role", withKey("owner:name:" + h.path("safe.pem")), 1, `owner key name has the role "owner"`},
		{"a private key", withKey("spare:name:" + h.path("private.pem")), 1, "is not one PEM block PUBLIC KEY: give the public key alone"},
		{"two keys in a file", withKey("spare:name:" + h.path("two.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"a damaged key before another", withKey("spare:name:" + h.path("damaged body.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"a key with a damaged first line before another", withKey("spare:name:" + h.path("damaged begin.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"a key without its last line before another", withKey("spare:name:" + h.path("damaged end.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"a block that is no key before a key", withKey("spare:name:" + h.path("another block.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"text before a key", withKey("spare:name:" + h.path("text before.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"text in a key", withKey("spare:name:" + h.path("a header.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"text after a key", withKey("spare:name:" + h.path("text after.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"a damaged key", withKey("spare:name:" + h.path("a damaged key.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"a damaged key after another", withKey("spare:name:" + h.path("a damaged key too.pem")), 1, "is not one PEM block PUBLIC KEY"},
		{"a file without PEM", withKey("spare:name:" + h.path("rules")), 1, "is not one PEM block PUBLIC KEY"},
		{"a broken key", withKey("spare:name:" + h.path("broken.pem")), 1, "the file has no public key"},
		{"a key of another kind", withKey("spare:name:" + h.path("ed25519.pem")), 1, "owner key name is not an ECDSA P-384 key, the one kind ES takes"},
		{"an argument too many", append(first[:len(first):len(first)], "extra"), 2, "usage: es policy draft"},
	} {
		code, stdout, stderr := runPolicy(append([]string{"draft"}, c.args...)...)
		if code != c.code || stdout != "" || !strings.Contains(stderr, c.want) || strings.Contains(stderr, "PRIVATE") {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q, want %d and %q", c.name, code, stdout, stderr, c.code, c.want)
		}
	}
	code, stdout, stderr := runPolicy(append([]string{"draft"}, first...)...)
	const fewKeys = "with 2 owner keys, one lost key means that the keys can never change again: name a third\n"
	if code != 0 || !strings.HasSuffix(stderr, "; 1 rules; read the policy file before you sign it\nes policy draft: warning: "+fewKeys) {
		t.Fatalf("a draft with two keys: exit %d, %q", code, stderr)
	}
	h.write(t, "two-keys", stdout)
	if code, _, stderr := h.install("two-keys", append(h.sign(t, "two-keys", "desk:new", "bag:new"), h.trusted("desk", "bag")...)...); code != 0 || stderr != "es policy install: warning: "+fewKeys {
		t.Fatalf("an install with two keys: exit %d, %q", code, stderr)
	}
}

// The files that a person names are read whole, wherever they are, and a file
// that cannot be read whole gives no draft.
func TestDraftReadsWholeFilesUpToTheirLimit(t *testing.T) {
	h := newPolicyHost(t)
	desk, err := os.ReadFile(h.path("desk.pem"))
	if err != nil {
		t.Fatal(err)
	}
	const longestKeyFile = 4096
	h.write(t, "a:b.pem", string(desk)+strings.Repeat("\n", longestKeyFile-len(desk)))
	h.write(t, "long.pem", string(desk)+strings.Repeat("\n", longestKeyFile+1-len(desk)))
	withKey := func(file string) []string {
		return append([]string{"draft", "-installation", h.installation, "-rules", h.path("rules"), "-owner-key", "everyday:desk:" + h.path(file)}, h.ownerKeys("bag", "safe")...)
	}
	code, stdout, stderr := runPolicy(withKey("a:b.pem")...)
	document, err := ownerpolicy.Decode([]byte(stdout))
	if code != 0 || err != nil || document.OwnerKeys[0] != h.keys["desk"].OwnerKey {
		t.Fatalf("a key file as long as ES takes, with a colon in its name: exit %d, %v, %q", code, err, stderr)
	}
	// This line is what the owner compares with their own record.
	want := "es policy draft: revision 1 of the owner policy of installation " + h.installation + ", digest " + controlstate.DigestText(ownerpolicy.Digest([]byte(stdout))) + ", owner keys: " +
		"desk (everyday) " + h.keys["desk"].Fingerprint() + ", bag (everyday) " + h.keys["bag"].Fingerprint() + ", safe (spare) " + h.keys["safe"].Fingerprint() +
		"; 1 rules; read the policy file before you sign it\n"
	if stderr != want {
		t.Fatalf("es policy draft says %q, want %q", stderr, want)
	}
	if code, stdout, stderr := runPolicy(withKey("long.pem")...); code != 1 || stdout != "" || !strings.Contains(stderr, "long.pem is longer than 4096 bytes") {
		t.Fatalf("a key file that is too long: exit %d, %q %q", code, stdout, stderr)
	}
	// A folder opens like a file and fails when it is read. Taken as an empty
	// file it would be a policy that permits nothing.
	if code, stdout, stderr := runPolicy(append([]string{"draft", "-installation", h.installation, "-rules", h.folder}, h.ownerKeys("desk", "bag", "safe")...)...); code != 1 || stdout != "" || !strings.Contains(stderr, "-rules: read "+h.folder) {
		t.Fatalf("a folder in place of the rules: exit %d, %q %q", code, stdout, stderr)
	}
}

// A policy file or a signing input that was not written whole is an error, and the
// owner is not told what it is.
func TestPolicyCommandsSayWhenTheirOutputWasNotWritten(t *testing.T) {
	h := newPolicyHost(t)
	h.installFirst(t)
	for want, args := range map[string][]string{
		"es policy draft: write the policy: no space left\n":                {"draft", "-previous", h.path("policy-1"), "-rules", h.path("narrow")},
		"es policy signing-input: write the signing input: no space left\n": {"signing-input", "-policy", h.path("policy-1"), "-role", "new"},
		"es policy show: write the policy: no space left\n":                 {"show", "-config", h.config},
	} {
		var stderr bytes.Buffer
		if code := esapp.RunPolicy(args, fullDisk{}, &stderr); code != 1 || stderr.String() != want {
			t.Fatalf("es policy %s: exit %d, %q, want %q", args[0], code, stderr.String(), want)
		}
	}
}

// es policy signing-input prints something to sign only for a policy that ES
// takes.
func TestSigningInputRefusesAPolicyThatESWouldRefuse(t *testing.T) {
	h := newPolicyHost(t)
	h.draftFirst(t)
	document, err := os.ReadFile(h.path("policy-1"))
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, "unusable", strings.Replace(string(document), "permit", "forbid", 1))
	for _, role := range []string{"everyday", "spare", "new"} {
		code, stdout, _ := runPolicy("signing-input", "-policy", h.path("policy-1"), "-role", role)
		if code != 0 || stdout != string(ownerpolicy.SigningInput(document, ownerpolicy.AlgorithmECDSAP384, role)) {
			t.Fatalf("signing input for %s: exit %d, %q", role, code, stdout)
		}
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-role", "new"}, 2, "-policy is required"},
		{[]string{"-policy", h.path("policy-1")}, 2, `-role "" is not one`},
		{[]string{"-policy", h.path("policy-1"), "-role", "owner"}, 2, `-role "owner" is not one: give everyday, spare or new`},
		{[]string{"-policy", h.path("none"), "-role", "new"}, 1, "-policy: open "},
		{[]string{"-policy", h.path("unusable"), "-role", "new"}, 1, "rule everything is a forbid"},
		{[]string{"-policy", h.path("policy-1"), "-role", "new", "-rule"}, 2, "flag provided but not defined: -rule\nUsage of es policy signing-input:\n"},
	} {
		if code, stdout, stderr := runPolicy(append([]string{"signing-input"}, c.args...)...); code != c.code || stdout != "" || !strings.Contains(stderr, c.want) {
			t.Fatalf("signing input %q: exit %d, %q %q", c.args, code, stdout, stderr)
		}
	}
	usage := "usage: es policy draft -installation <id> -rules <file> -owner-key <role>:<name>:<public key file> -owner-key ...\n" +
		"       es policy draft -previous <policy file> -rules <file>\n" +
		"       es policy draft -previous <policy file> -owner-key <role>:<name>:<public key file> -owner-key ...\n" +
		"       es policy signing-input -policy <policy file> -role everyday|spare|new\n" +
		"       es policy install -config <es.json> -policy <policy file> -signature <role>:<file> ... [-trust-owner-key <sha256:...> ...]\n" +
		"       es policy show -config <es.json> [-revision <n>]\n"
	for _, args := range [][]string{nil, {"sign"}, {"statement"}, {"show", "-config", h.config, "extra"}} {
		if code, stdout, stderr := runPolicy(args...); code != 2 || stdout != "" || stderr != usage {
			t.Fatalf("es policy %q: exit %d, %q %q", args, code, stdout, stderr)
		}
	}
	for want, args := range map[string][]string{
		"give the policy file with -policy, and each signature": {"install", "-config", h.config, "-policy", h.path("policy-1")},
		`-signature "x": write it as <role>:<file>`:             {"install", "-config", h.config, "-policy", h.path("policy-1"), "-signature", "x"},
		`-signature "new:": write it as <role>:<file>`:          {"install", "-config", h.config, "-policy", h.path("policy-1"), "-signature", "new:"},
		`-signature ":x": write it as <role>:<file>`:            {"install", "-config", h.config, "-policy", h.path("policy-1"), "-signature", ":x"},
		"give the policy file with -policy, and each":           {"install", "-config", h.config, "-signature", "new:" + h.path("policy-1")},
		`-revision "0" is not the number of a revision: give`:   {"show", "-config", h.config, "-revision", "0"},
	} {
		if code, stdout, stderr := runPolicy(args...); code != 2 || stdout != "" || !strings.Contains(stderr, want) {
			t.Fatalf("es policy %q: exit %d, %q, want %q", args, code, stderr, want)
		}
	}
}

func exampleEd25519PublicKey(t *testing.T) (any, string) {
	t.Helper()
	encoded := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, bytes.Repeat([]byte{9}, 32)...)
	key, err := x509.ParsePKIXPublicKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}))
}
