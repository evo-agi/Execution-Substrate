// Command revocationcarryover carries a host's artifact revocations over to
// claims schema v2, or back to claims schema v1 for a rollback. It is
// read-only: it prints, and changes no file.
//
// Claims schema v2 put the publisher into the artifact digest
// (.docs/system_overview/contracts.md, section 3). An artifact published
// under schema v1 has to be published again, and then gets a new artifact
// digest. EGS's runtime_trust.artifact_policy.revoked_artifacts names
// artifacts by digest, so a revoked v1 artifact that is published again would
// not be revoked under its new digest. For each revoked digest, this command
// reads the record ARS holds for it, checks it as ES did before schema v2
// (the AGS seal, and that the digest is the v1 digest of the record's payload
// digest, artifact type and intent digest), and prints the v2 digest the same
// publisher gets when it publishes the same artifact again. The operator adds
// those digests with step 2 of the Revoke runbook before ES and AGS are
// upgraded (.runbooks/system/Governed Execution ES Revoke An Artifact Or
// Signer.md, "Carry revocations over to claims schema v2").
//
// With -rollback it goes the other way, for a rollback of ES and AGS to
// claims schema v1 (.docs/system_overview/remote_supported_host_alpha.md,
// "Claims Schema v2 Move"): for each revoked digest whose record is in schema
// v2, it prints the claims schema v1 digest of the record's payload digest,
// artifact type and intent digest, derived by the rule ES on schema v1
// applies, Go's encoding/json included (it escapes &, <, > and other
// characters that a hand-written JSON text would not).
//
// A revocation is in effect only once EGS serves it and ES has fetched it.
// EGS reads egs.json only when it starts. An ES that asks EGS at each request
// fetches the list at its next request; an older ES fetched it only when it
// started (Revoke runbook, "What is it?" and step 7), and the command cannot
// tell which ES the host runs. So it also asks systemd whether EGS and ES run
// and ES started after EGS, and asks the running EGS for the list it serves,
// with the EGS client settings of es.json, on the route ES reads: the v2
// trust model, with a fresh nonce. It asks systemd again once EGS has
// answered: an EGS or ES that restarted or changed state while it ran is
// reported, since the list it read may then not be the one ES holds.
//
// It reads ARS's current index and every AGS signing key backup the rotation
// tool left (each holds the ARS index and the ES config it retired, and the
// blobs stay in ARS's blob store), so a record retired by a key rotation is
// found and checked with the key that signed it. It reads only
// runtime_trust from egs.json, and only verification.provenance and
// dependencies.execution_governance from es.json, decoded and checked by ES's
// own config package (es/config), and prints no other field.
//
// Usage: revocationcarryover [-rollback] [-egs-config path] [-ars-config path]
// [-es-config path] [-signing-key-backups dir] [-allow-lapse digest]...
//
// Exit status: 0 every revoked artifact digest is carried over (each digest it
// derives is already revoked, or the record is already in the schema it
// carries to) and in effect (EGS serves each one, and ES started after EGS);
// 1 not yet: a digest to add, a revoked digest no registry holds, a record
// that fails a check, a revoked digest EGS does not serve, an EGS or ES that
// is not active, an ES that started before EGS, or an EGS or ES that
// restarted or changed state while the command ran; 2 usage, or a config,
// index, backup, unit state or EGS answer it cannot read.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	arscontract "execution-substrate/ars/contract"
	arsindex "execution-substrate/ars/index"
	arsstore "execution-substrate/ars/store"
	egscontract "execution-substrate/egs/contract"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/knownkeys"
	"execution-substrate/internal/observability"
)

const (
	defaultEGSConfig         = "/etc/execution-substrate/egs.json"
	defaultARSConfig         = "/etc/execution-substrate/ars.json"
	defaultESConfig          = "/etc/execution-substrate/es.json"
	defaultSigningKeyBackups = "/var/backups/execution-substrate-signing-keys"

	// retiredSchemaVersion is claims schema v1, whose artifact digest does not
	// name the publisher. This command is the only code that still reads it.
	retiredSchemaVersion = "v1"
	// backupIndexName and backupESConfigName are the copies the signing key
	// rotation writes into each backup folder
	// (.docs/system_overview/remote_supported_host_alpha.md, "Remote Signing
	// Key Rotation", steps 2 and 5).
	backupIndexName    = "ars-index.json"
	backupESConfigName = "es.json"

	// egsUnit and esUnit are the systemd units of EGS and ES on the host
	// (Revoke runbook, step 3).
	egsUnit = "egs.service"
	esUnit  = "es.service"
	// maxTrustModelBytes bounds EGS's answer as ES bounds it
	// (.docs/execution_lifecycle/contracts.md: 256 KiB for trust-model JSON).
	maxTrustModelBytes = 256 << 10
)

// systemctlPath is the systemctl the command asks for the units' state. The
// tests point it at a stand-in.
var systemctlPath = "/usr/bin/systemctl"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// stopped is the last line after an error.
const stopped = "revocationcarryover: this error stopped the check, so this run says nothing about the revocations"

type digestList []string

func (d *digestList) String() string { return strings.Join(*d, ",") }

func (d *digestList) Set(value string) error {
	if arsstore.ValidateDigest(value) != nil {
		return fmt.Errorf("%q is not sha256: and 64 lower-case hex characters", value)
	}
	*d = append(*d, value)
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("revocationcarryover", flag.ContinueOnError)
	flags.SetOutput(stderr)
	egsPath := flags.String("egs-config", defaultEGSConfig, "EGS config; only runtime_trust is read")
	arsPath := flags.String("ars-config", defaultARSConfig, "ARS config; only storage is read")
	esPath := flags.String("es-config", defaultESConfig, "ES config; only verification.provenance and dependencies.execution_governance are read")
	backupsDir := flags.String("signing-key-backups", defaultSigningKeyBackups, "folder of AGS signing key backups; a missing folder means none")
	rollback := flags.Bool("rollback", false, "carry the revocations back to claims schema v1, for a rollback of ES and AGS")
	var lapses digestList
	flags.Var(&lapses, "allow-lapse", "a revoked artifact digest that no registry holds, whose revocation you accept will match nothing after the upgrade or rollback (repeatable)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		printLine(stderr, "revocationcarryover: unexpected argument %q", flags.Arg(0))
		return 2
	}

	report, err := carryOver(*egsPath, *arsPath, *esPath, *backupsDir, lapses, *rollback)
	if err != nil {
		printLine(stderr, "revocationcarryover: %v", err)
		// The error can quote a text long enough to fill the terminal, so the
		// last word is the command's own.
		printLine(stderr, stopped)
		return 2
	}
	report.write(stdout)
	if report.complete() && report.inEffect() {
		return 0
	}
	return 1
}

// verifier is one AGS provenance key, as ES's verification.provenance names it.
type verifier struct {
	keyID     string
	algorithm string
	publicKey ed25519.PublicKey
}

// registry is one ARS index with the AGS key that sealed its records.
type registry struct {
	label   string
	entries map[string]arsindex.Entry
	key     verifier
}

// carried is one revoked artifact digest carried over, or back, for one
// publisher.
type carried struct {
	from      string
	to        string
	publisher string
	registry  string
}

type report struct {
	rollback   bool
	registries []string
	revoked    int
	carried    []carried
	toAdd      []carried
	already    []string
	notFound   []string
	lapsed     []string
	refused    []string
	// notServed are the revoked digests in egs.json that the running EGS
	// does not serve; notInEffect says why ES may not hold what EGS serves.
	notServed   []string
	notInEffect []string
}

func (r report) complete() bool {
	return len(r.toAdd) == 0 && len(r.notFound) == 0 && len(r.refused) == 0
}

func (r report) inEffect() bool {
	return len(r.notServed) == 0 && len(r.notInEffect) == 0
}

// printLine writes one line. Parts of it can come from a server that ES would
// not trust or from a record that nobody has checked, so all of it passes
// through LogText: it stays one line and brings no terminal command with it.
func printLine(w io.Writer, format string, values ...any) {
	fmt.Fprintln(w, observability.LogText(fmt.Sprintf(format, values...)))
}

func (r report) write(w io.Writer) {
	verb, carries, schema, lapse := "carried over", "carries over", "claims schema v2", "its revocation matches nothing after the upgrade"
	if r.rollback {
		verb, carries, schema, lapse = "carried back", "carries back", "claims schema v1", "if it is a claims schema v2 digest, its revocation matches nothing after the rollback"
	}
	for _, line := range r.registries {
		printLine(w, "%s", line)
	}
	for _, c := range r.carried {
		printLine(w, "%s: %s -> %s (publisher %s, registry %s)", verb, c.from, c.to, c.publisher, c.registry)
	}
	for _, d := range r.already {
		printLine(w, "already %s: %s", schema, d)
	}
	for _, c := range r.toAdd {
		printLine(w, "to add: %s (%s %s, publisher %s, registry %s)", c.to, carries, c.from, c.publisher, c.registry)
	}
	for _, d := range r.notFound {
		printLine(w, "not found: %s is in no registry index read, so no %s digest can be derived for it", d, schema)
	}
	for _, d := range r.lapsed {
		printLine(w, "lapse allowed: %s is in no registry index read; %s", d, lapse)
	}
	for _, line := range r.refused {
		printLine(w, "refused: %s", line)
	}
	for _, d := range r.notServed {
		printLine(w, "not served: %s is in egs.json, but the list EGS serves does not hold it", d)
	}
	for _, line := range r.notInEffect {
		printLine(w, "not in effect: %s", line)
	}
	printLine(w, "revoked artifact digests: %d; %s: %d; already %s: %d; to add: %d; not found: %d; lapse allowed: %d; refused: %d; not served: %d",
		r.revoked, verb, len(r.carried), schema, len(r.already), len(r.toAdd), len(r.notFound), len(r.lapsed), len(r.refused), len(r.notServed))
	switch {
	case r.complete() && r.inEffect():
		printLine(w, "every revoked artifact digest is %s to %s and in effect", verb, schema)
	case r.complete():
		printLine(w, "%s, but not in effect: restart EGS and then ES (step 3 of the Revoke runbook), and run this again", verb)
	case len(r.toAdd) > 0 && len(r.notFound) == 0 && len(r.refused) == 0:
		printLine(w, "not yet %s: add each \"to add\" digest with step 2 of the Revoke runbook, restart EGS and then ES, and run this again", verb)
	default:
		printLine(w, "not %s: resolve each \"not found\" and \"refused\" line (see the Revoke runbook), add each \"to add\" digest, and run this again", verb)
	}
}

func carryOver(egsPath, arsPath, esPath, backupsDir string, lapses []string, rollback bool) (report, error) {
	revoked, err := loadRevokedArtifacts(egsPath)
	if err != nil {
		return report{}, err
	}
	rootDir, indexPath, err := loadARSStorage(arsPath)
	if err != nil {
		return report{}, err
	}
	blobs, err := arsstore.NewFilesystemStore(rootDir)
	if err != nil {
		return report{}, fmt.Errorf("%s: %w", arsPath, err)
	}
	currentKey, egs, err := loadHostESConfig(esPath)
	if err != nil {
		return report{}, err
	}
	registries, out, err := loadRegistries(indexPath, currentKey, backupsDir)
	if err != nil {
		return report{}, err
	}
	out.rollback = rollback
	out.revoked = len(revoked)

	revokedSet := map[string]bool{}
	for _, digest := range revoked {
		revokedSet[digest] = true
	}

	// First pass: every record any registry holds for a revoked digest. A
	// record in the schema the command carries from is carried to the
	// digest of the same artifact in the other schema; a record already in
	// the schema it carries to stays as it is. Either way, the record's
	// digest in the other schema is derived from a revocation, so it is no
	// revocation of its own that could lapse.
	targets := map[string]bool{}
	found := map[string]bool{}
	seen := map[[2]string]bool{}
	for _, digest := range revoked {
		for _, reg := range registries {
			entry, ok := reg.entries[digest]
			if !ok {
				continue
			}
			found[digest] = true
			result, err := checkRecord(digest, entry, blobs, reg.key)
			if err != nil {
				out.refused = append(out.refused, fmt.Sprintf("%s in registry %s: %v", digest, reg.label, err))
				continue
			}
			targets[result.other] = true
			if result.retired == rollback {
				if !seen[[2]string{digest, digest}] {
					seen[[2]string{digest, digest}] = true
					out.already = append(out.already, digest)
				}
				continue
			}
			if seen[[2]string{digest, result.other}] {
				continue
			}
			seen[[2]string{digest, result.other}] = true
			c := carried{from: digest, to: result.other, publisher: result.publisher, registry: reg.label}
			if revokedSet[result.other] {
				out.carried = append(out.carried, c)
			} else {
				out.toAdd = append(out.toAdd, c)
			}
		}
	}

	// Second pass: a revoked digest no registry holds is either a digest this
	// command derived (already added) or one it cannot carry.
	allowed := map[string]bool{}
	for _, digest := range lapses {
		allowed[digest] = true
	}
	for _, digest := range revoked {
		if found[digest] || targets[digest] {
			continue
		}
		if allowed[digest] {
			out.lapsed = append(out.lapsed, digest)
			delete(allowed, digest)
			continue
		}
		out.notFound = append(out.notFound, digest)
	}
	for _, digest := range lapses {
		if allowed[digest] {
			out.refused = append(out.refused, fmt.Sprintf("-allow-lapse %s: not a revoked artifact digest that no registry holds", digest))
			delete(allowed, digest)
		}
	}

	if err := checkInEffect(&out, revoked, egs); err != nil {
		return report{}, err
	}
	return out, nil
}

// checkInEffect adds to out what keeps the revocations in egs.json from being
// in effect. EGS reads egs.json only when it starts, and ES fetches EGS's
// list only when it starts and does not start without it (Revoke runbook,
// step 3). So they are in effect when EGS and ES are active, ES started
// after EGS, and the running EGS serves each one. Both units' state is read
// again after EGS answers and must be unchanged: if EGS restarted in between,
// the list read came from an EGS that ES may never have asked. EGS's
// signature over the list is not checked here: the ES that started after EGS
// checked it, or it would not be active.
func checkInEffect(out *report, revoked []string, egs esconfig.DependencyConfig) error {
	egsState, err := unitState(egsUnit)
	if err != nil {
		return err
	}
	esState, err := unitState(esUnit)
	if err != nil {
		return err
	}
	for _, unit := range []struct {
		name  string
		state unitStart
	}{{egsUnit, egsState}, {esUnit, esState}} {
		if unit.state.activeState != "active" {
			out.notInEffect = append(out.notInEffect, fmt.Sprintf("%s is %s, not active", unit.name, unit.state.activeState))
		}
	}
	if egsState.activeState != "active" {
		// No running EGS to ask.
		return nil
	}
	if esState.activeState == "active" && esState.started <= egsState.started {
		out.notInEffect = append(out.notInEffect, fmt.Sprintf("%s started before %s, so ES may hold an older list than EGS serves", esUnit, egsUnit))
	}
	served, err := servedRevocations(egs)
	if err != nil {
		return err
	}
	servedSet := map[string]bool{}
	for _, digest := range served {
		servedSet[digest] = true
	}
	for _, digest := range revoked {
		if !servedSet[digest] {
			out.notServed = append(out.notServed, digest)
		}
	}
	// EGS answered: the states read before must still hold, or the answer may
	// come from another EGS than the one ES was compared with.
	egsAfter, err := unitState(egsUnit)
	if err != nil {
		return err
	}
	esAfter, err := unitState(esUnit)
	if err != nil {
		return err
	}
	for _, unit := range []struct {
		name          string
		before, after unitStart
	}{{egsUnit, egsState, egsAfter}, {esUnit, esState, esAfter}} {
		if unit.after != unit.before {
			out.notInEffect = append(out.notInEffect, fmt.Sprintf("%s restarted or changed state while this command ran, so the list EGS served may not be the one ES holds", unit.name))
		}
	}
	return nil
}

// unitStart is what systemd says about a unit: its ActiveState, and when its
// main process started, in microseconds of the monotonic clock, which no
// change of the wall clock moves.
type unitStart struct {
	activeState string
	started     uint64
}

func unitState(unit string) (unitStart, error) {
	command := exec.Command(systemctlPath, "show", "--property=ActiveState", "--property=ExecMainStartTimestampMonotonic", unit)
	command.Dir = "/"
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return unitStart{}, fmt.Errorf("systemctl show %s: %v: %s", unit, err, strings.TrimSpace(stderr.String()))
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(output), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, twice := values[key]; !ok || twice {
			return unitStart{}, fmt.Errorf("systemctl show %s: unexpected line %q", unit, line)
		}
		values[key] = value
	}
	activeState, haveState := values["ActiveState"]
	startText, haveStart := values["ExecMainStartTimestampMonotonic"]
	if !haveState || !haveStart || len(values) != 2 {
		return unitStart{}, fmt.Errorf("systemctl show %s: want ActiveState and ExecMainStartTimestampMonotonic, got %d lines", unit, len(values))
	}
	started, err := strconv.ParseUint(startText, 10, 64)
	if err != nil {
		return unitStart{}, fmt.Errorf("systemctl show %s: ExecMainStartTimestampMonotonic %q is not a number", unit, startText)
	}
	if activeState == "active" && started == 0 {
		return unitStart{}, fmt.Errorf("systemctl show %s: the unit is active, but ExecMainStartTimestampMonotonic is 0", unit)
	}
	return unitStart{activeState: activeState, started: started}, nil
}

// The two parts of es.json the command reads, by their keys from the top.
// es/config's DecodePart decodes each into the type ES's Config gives it, with
// the key rules ES's config loader applies to it (every key on the way to the
// part and inside it spelled exactly as ES spells it and given once, and no
// field inside it that the type does not have), and each is then checked with
// its own type's Validate, the check ES makes when it starts. So a part that
// today's ES refuses at start is refused here too. Only these parts are read,
// not the whole file with config.Load: a signing key backup holds the es.json
// of an earlier ES, and in the runs before the ES upgrade and after an ES
// rollback the host's es.json is the file of an ES other than the one this
// command is built from. config.Load can refuse such a file for a key outside
// the two parts that another ES requires or no longer knows, although the
// parts mean the same to both. Of a backup's es.json only the provenance key
// is read.
var (
	egsSettingsPart = []string{"dependencies", "execution_governance"}
	provenancePart  = []string{"verification", "provenance"}
)

func readESConfig(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ES config: %w", err)
	}
	return data, nil
}

// loadHostESConfig reads the host's es.json once: the AGS provenance key and
// dependencies.execution_governance, how ES reaches EGS, each read and
// checked as ES reads and checks it when it starts.
func loadHostESConfig(path string) (verifier, esconfig.DependencyConfig, error) {
	data, err := readESConfig(path)
	if err != nil {
		return verifier{}, esconfig.DependencyConfig{}, err
	}
	key, _, err := provenanceKey(path, data)
	if err != nil {
		return verifier{}, esconfig.DependencyConfig{}, err
	}
	egs, err := esconfig.DecodePart[esconfig.DependencyConfig](data, egsSettingsPart...)
	if err != nil {
		return verifier{}, esconfig.DependencyConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := egs.Validate(strings.Join(egsSettingsPart, ".")); err != nil {
		return verifier{}, esconfig.DependencyConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	return key, egs, nil
}

// servedRevocations asks the running EGS for the runtime trust it serves, on
// EGS's v2 trust model route with a nonce drawn for this request, with the
// client ES builds from the same settings (es/admission/service.go,
// newDependencyClient and fetchVerifiedNoncedTrustModel), and returns its
// revoked artifact digests. Like ES, it refuses an answer that is not
// strictly the v2 shape, that answers another nonce, or whose format,
// sequence or lists are outside their rules. Unlike ES, it does not check
// EGS's signature, for it reads no verification.trust_model: it relies on
// EGS's TLS identity, as it did on the v1 route. An EGS that answers 404
// predates the v2 route, and the command says to upgrade it. When it cannot
// reach EGS, it names only the scheme and host of EGS's URL: the rest of the
// URL can hold a secret.
// TestReadsEGSsListExactlyWhenESDoes runs ES's own start beside it on the
// same es.json, TestAppliesEveryEGSClientSettingOfES fails when ES's settings
// gain a field, and TestBuildsItsEGSClientWithTheFieldsESSets fails when ES's
// client, its transport or its TLS config sets a field this one does not, or
// the reverse.
func servedRevocations(d esconfig.DependencyConfig) ([]string, error) {
	certificate, err := tls.LoadX509KeyPair(d.ClientCertFile, d.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: load ES's client certificate: %v", err)
	}
	rootPEM, err := os.ReadFile(d.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: read the root CA: %v", err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("ask EGS for its list: %s holds no certificate", d.RootCAFile)
	}
	base, err := url.Parse(d.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: %v", err)
	}
	timeout := time.Duration(d.TimeoutSeconds) * time.Second
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
		ReadBufferSize:      observability.ClientReadBufferBytes,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      rootCAs,
			ServerName:   d.ServerName,
			Certificates: []tls.Certificate{certificate},
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var drawn [egscontract.NoncedTrustModelNonceBytes]byte
	if _, err := rand.Read(drawn[:]); err != nil {
		return nil, fmt.Errorf("ask EGS for its list: draw a nonce: %v", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(drawn[:])
	query := url.Values{egscontract.NoncedTrustModelNonceParameter: {nonce}}
	response, err := client.Get(base.ResolveReference(&url.URL{Path: egscontract.NoncedTrustModelPath, RawQuery: query.Encode()}).String())
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: cannot reach EGS at %s://%s: %s", base.Scheme, base.Host, observability.ConnectionProblem(err, "EGS"))
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("ask EGS for its list: EGS does not serve GET %s (it answered 404); upgrade EGS to a build that serves it, then run the command again", egscontract.NoncedTrustModelPath)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ask EGS for its list: EGS answered %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxTrustModelBytes+1))
	if err != nil {
		return nil, fmt.Errorf("ask EGS for its list: read the answer: %v", err)
	}
	if len(body) > maxTrustModelBytes {
		return nil, fmt.Errorf("ask EGS for its list: the answer is larger than %d bytes", maxTrustModelBytes)
	}
	var answer struct {
		TrustModel egscontract.NoncedTrustModel `json:"trust_model"`
		Algorithm  string                       `json:"algorithm"`
		KeyID      string                       `json:"key_id"`
		Signature  string                       `json:"signature"`
	}
	if err := decodeStrict(body, &answer); err != nil {
		return nil, fmt.Errorf("ask EGS for its list: decode the answer: %v", err)
	}
	if answer.TrustModel.Nonce != nonce {
		return nil, errors.New("ask EGS for its list: EGS answered another nonce")
	}
	if _, err := answer.TrustModel.CanonicalBytes(); err != nil {
		return nil, fmt.Errorf("ask EGS for its list: %v", err)
	}
	return answer.TrustModel.RuntimeTrust.Normalized().ArtifactPolicy.RevokedArtifacts, nil
}

func loadRevokedArtifacts(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read EGS config: %w", err)
	}
	// Only runtime_trust is decoded: the egs.json of a host from before the
	// secret store also holds EGS's private key.
	var doc struct {
		RuntimeTrust egscontract.RuntimeTrustPolicy `json:"runtime_trust"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode %s: runtime_trust is not as EGS reads it", path)
	}
	if err := doc.RuntimeTrust.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc.RuntimeTrust.Normalized().ArtifactPolicy.RevokedArtifacts, nil
}

func loadARSStorage(path string) (string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("read ARS config: %w", err)
	}
	var doc struct {
		Storage struct {
			RootDir   string `json:"root_dir"`
			IndexFile string `json:"index_file"`
		} `json:"storage"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", "", fmt.Errorf("decode %s: %v", path, err)
	}
	if strings.TrimSpace(doc.Storage.RootDir) == "" || strings.TrimSpace(doc.Storage.IndexFile) == "" {
		return "", "", fmt.Errorf("%s: storage.root_dir and storage.index_file are required", path)
	}
	return doc.Storage.RootDir, doc.Storage.IndexFile, nil
}

// loadProvenanceKey reads the AGS provenance key from the es.json at path, a
// signing key backup's copy, read and checked as ES reads and checks it when
// it starts. The backup's other parts are not read. A copy that trusts a key
// anyone can sign with (internal/knownkeys), such as the AGS key the
// repository's example configurations published, which a host trusted until
// its first key rotation, is refused as ES refuses it. But ES's refusal says
// to give the host its own key, which is no step for a backup: anyone could
// have sealed the backup's records, so none of them can be checked, and the
// refusal names the backup and says to move it out (red-team D of PR #122,
// RT122-1).
func loadProvenanceKey(path string) (verifier, error) {
	data, err := readESConfig(path)
	if err != nil {
		return verifier{}, err
	}
	key, anyoneCanSign, err := provenanceKey(path, data)
	if err != nil && anyoneCanSign {
		folder := filepath.Dir(path)
		return verifier{}, fmt.Errorf("signing key backup %s: its %s trusts a key anyone can sign with, so no record in it can be checked; move that folder out of %s and run this again", folder, backupESConfigName, filepath.Dir(folder))
	}
	return key, err
}

// provenanceKey is verification.provenance of an es.json, decoded and checked
// as ES decodes and checks it, known keys refused included, and made into a
// verifier from the key ES makes its own from (es/config, Ed25519Key). With
// ES's refusal it also reports whether the part's key is one anyone can sign
// with (internal/knownkeys: a known key or a point of small order), so that a
// backup's refusal can say what to do with the backup.
func provenanceKey(path string, data []byte) (key verifier, anyoneCanSign bool, err error) {
	p, err := esconfig.DecodePart[esconfig.SignerVerifierConfig](data, provenancePart...)
	if err != nil {
		return verifier{}, false, fmt.Errorf("%s: %w", path, err)
	}
	// Before Validate, whose refusal of a known key ends this function: until
	// Validate passes, this key only answers whether anyone can sign with it.
	keyID, publicKey, keyErr := p.Ed25519Key()
	anyoneCanSign = keyErr == nil && knownkeys.Check(strings.Join(provenancePart, "."), publicKey) != nil
	if err := p.Validate(strings.Join(provenancePart, ".")); err != nil {
		return verifier{}, anyoneCanSign, fmt.Errorf("%s: %w", path, err)
	}
	if keyErr != nil {
		return verifier{}, false, fmt.Errorf("%s: %w", path, keyErr)
	}
	return verifier{keyID: keyID, algorithm: "ed25519", publicKey: publicKey}, false, nil
}

func loadRegistries(indexPath string, currentKey verifier, backupsDir string) ([]registry, report, error) {
	var out report
	current, err := arsindex.Read(indexPath)
	if err != nil {
		return nil, out, fmt.Errorf("%s: %w", indexPath, err)
	}
	registries := []registry{{label: "current", entries: current, key: currentKey}}
	out.registries = append(out.registries, fmt.Sprintf("registry current: %s, %d records, AGS key %s", indexPath, len(current), currentKey.keyID))

	entries, err := os.ReadDir(backupsDir)
	if errors.Is(err, os.ErrNotExist) {
		out.registries = append(out.registries, fmt.Sprintf("signing key backups: none (%s does not exist)", backupsDir))
		return registries, out, nil
	}
	if err != nil {
		return nil, out, fmt.Errorf("read signing key backups: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		folder := filepath.Join(backupsDir, name)
		info, err := os.Lstat(folder)
		if err != nil {
			return nil, out, fmt.Errorf("read signing key backup %s: %w", folder, err)
		}
		if !info.IsDir() {
			return nil, out, fmt.Errorf("%s is not a folder: the signing key backups folder holds only backup folders", folder)
		}
		if strings.HasPrefix(name, ".") {
			// The rotation builds a backup under a .incomplete- name and
			// renames it only once every copy is on disk.
			out.registries = append(out.registries, fmt.Sprintf("registry skipped: %s (an incomplete backup)", folder))
			continue
		}
		backupIndex := filepath.Join(folder, backupIndexName)
		if _, err := os.Lstat(backupIndex); errors.Is(err, os.ErrNotExist) {
			// The rotation copies the index at its step 5; a backup without
			// one never retired the index it left in place.
			out.registries = append(out.registries, fmt.Sprintf("registry skipped: %s (holds no %s: that rotation did not retire the index)", folder, backupIndexName))
			continue
		}
		index, err := arsindex.Read(backupIndex)
		if err != nil {
			return nil, out, fmt.Errorf("%s: %w", backupIndex, err)
		}
		key, err := loadProvenanceKey(filepath.Join(folder, backupESConfigName))
		if err != nil {
			return nil, out, err
		}
		registries = append(registries, registry{label: name, entries: index, key: key})
		out.registries = append(out.registries, fmt.Sprintf("registry %s: %s, %d records, AGS key %s", name, backupIndex, len(index), key.keyID))
	}
	return registries, out, nil
}

// recordResult is a checked record: whether it is in the retired claims
// schema v1, the digest of the same artifact in the other schema (v2 for a v1
// record, v1 for a v2 record), and its publisher.
type recordResult struct {
	retired   bool
	other     string
	publisher string
}

// checkRecord follows the index entry to the evidence ARS holds for digest
// and checks it as ES does: the discovery record names digest and the
// evidence's identity, the evidence is sealed by key, and its artifact digest
// is the one its schema's rule derives.
func checkRecord(digest string, entry arsindex.Entry, blobs *arsstore.FilesystemStore, key verifier) (recordResult, error) {
	discoveryBytes, err := blobs.Read(entry.DiscoveryDigest)
	if err != nil {
		return recordResult{}, fmt.Errorf("discovery record %s: %v", entry.DiscoveryDigest, err)
	}
	var discovery arscontract.ArtifactDiscovery
	if err := decodeStrict(discoveryBytes, &discovery); err != nil {
		return recordResult{}, fmt.Errorf("discovery record %s: %v", entry.DiscoveryDigest, err)
	}
	if discovery.Artifact.ArtifactDigest != digest {
		return recordResult{}, fmt.Errorf("discovery record %s names artifact %s", entry.DiscoveryDigest, discovery.Artifact.ArtifactDigest)
	}
	evidenceBytes, err := blobs.Read(discovery.Evidence.Digest)
	if err != nil {
		return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
	}
	var artifactEvidence evidence.ArtifactEvidence
	if err := decodeStrict(evidenceBytes, &artifactEvidence); err != nil {
		return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
	}
	identity := artifactEvidence.Claims.Package.Identity
	if strings.TrimSpace(identity.ArtifactDigest) != digest {
		return recordResult{}, fmt.Errorf("evidence %s claims artifact %s", discovery.Evidence.Digest, strings.TrimSpace(identity.ArtifactDigest))
	}
	if discovery.Payload.Digest != strings.TrimSpace(identity.PayloadDigest) ||
		discovery.Artifact.ArtifactType != strings.TrimSpace(identity.ArtifactType) ||
		discovery.Artifact.IntentDigest != strings.TrimSpace(identity.IntentDigest) {
		return recordResult{}, fmt.Errorf("discovery record %s does not match the identity of evidence %s", entry.DiscoveryDigest, discovery.Evidence.Digest)
	}

	switch artifactEvidence.Claims.SchemaVersion {
	case evidence.Version:
		// A record sealed before AGS signed statements is the key's as well,
		// and a revocation of it must not get lost.
		if err := evidence.Verify(artifactEvidence, key.keyID, key.algorithm, key.publicKey); err != nil && !errors.Is(err, evidence.ErrRetiredSeal) {
			return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
		}
		// Verify checked that digest is the v2 digest of these inputs, so
		// the v1 rule gets the inputs it checked.
		v1Digest := deriveV1ArtifactDigest(identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest)
		return recordResult{other: v1Digest, publisher: strings.TrimSpace(artifactEvidence.Claims.Package.Publication.Invoker.Principal)}, nil
	case retiredSchemaVersion:
		to, publisher, err := carryOverV1(artifactEvidence, digest, key)
		if err != nil {
			return recordResult{}, fmt.Errorf("evidence %s: %v", discovery.Evidence.Digest, err)
		}
		return recordResult{retired: true, other: to, publisher: publisher}, nil
	default:
		return recordResult{}, fmt.Errorf("evidence %s has claims schema_version %q", discovery.Evidence.Digest, artifactEvidence.Claims.SchemaVersion)
	}
}

// carryOverV1 checks a claims schema v1 record and returns the v2 artifact
// digest its publisher gets for the same payload, artifact type and intent.
func carryOverV1(artifactEvidence evidence.ArtifactEvidence, digest string, key verifier) (string, string, error) {
	identity := artifactEvidence.Claims.Package.Identity
	if identity.PublisherPrincipal != "" {
		return "", "", fmt.Errorf("a claims schema v1 record carries no publisher_principal")
	}
	v1Digest := deriveV1ArtifactDigest(identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest)
	if v1Digest != digest {
		return "", "", fmt.Errorf("artifact digest %s is not the claims schema v1 digest of its payload digest, artifact type and intent digest", digest)
	}
	publisher := strings.TrimSpace(artifactEvidence.Claims.Package.Publication.Invoker.Principal)
	if publisher == "" {
		return "", "", fmt.Errorf("claims.package.publication.invoker.principal is empty")
	}
	v2Digest, err := evidence.DeriveArtifactDigest(identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest, publisher)
	if err != nil {
		return "", "", err
	}
	canonical, err := v1CanonicalBytes(artifactEvidence.Claims, v1Digest, v2Digest, publisher)
	if err != nil {
		return "", "", err
	}
	if err := verifySeal(artifactEvidence.Seal, canonical, key); err != nil {
		return "", "", err
	}
	return v2Digest, publisher, nil
}

// deriveV1ArtifactDigest is the artifact identity rule of claims schema v1,
// frozen: the SHA-256 of the JSON that Go's encoding/json writes for the
// schema version, the payload digest, the artifact type and the intent
// digest, in that order. That JSON escapes &, <, >, U+2028 and U+2029, so a
// JSON text written by hand or by another encoder can give another digest
// (TestCarriesBackArtifactTypesGoEscapes pins it to the rule of trunk_dev
// cf61f1e). The inputs are checked by evidence.DeriveArtifactDigest, which
// carryOverV1 calls with the same ones, and by evidence.Verify for a
// schema v2 record.
func deriveV1ArtifactDigest(payloadDigest, artifactType, intentDigest string) string {
	canonical, err := json.Marshal(struct {
		SchemaVersion string `json:"schema_version"`
		PayloadDigest string `json:"payload_digest"`
		ArtifactType  string `json:"artifact_type"`
		IntentDigest  string `json:"intent_digest"`
	}{retiredSchemaVersion, strings.TrimSpace(payloadDigest), strings.TrimSpace(artifactType), strings.TrimSpace(intentDigest)})
	if err != nil {
		return ""
	}
	return evidence.ContentDigest(canonical)
}

// v1CanonicalBytes returns the bytes AGS sealed for a claims schema v1 record.
// Schema v2 changed exactly three things in the canonical claims bytes: the
// schema_version, the artifact_digest, and a publisher_principal field after
// intent_digest in claims.package.identity. So the v1 bytes are the v2 bytes
// of the same claims with those three undone; every other byte, and every
// check Claims.CanonicalBytes makes on the rest of the record, is shared.
// TestCarriesOverRecordsTheBaseAGSSealed checks this against records the
// AGS of trunk_dev f173058 (schema v1) sealed.
func v1CanonicalBytes(claims evidence.Claims, v1Digest, v2Digest, publisher string) ([]byte, error) {
	claims.SchemaVersion = evidence.Version
	claims.Package.Identity.ArtifactDigest = v2Digest
	claims.Package.Identity.PublisherPrincipal = publisher
	v2Bytes, err := claims.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	publisherJSON, err := json.Marshal(publisher)
	if err != nil {
		return nil, err
	}
	steps := []struct{ from, to string }{
		{`{"schema_version":"` + evidence.Version + `",`, `{"schema_version":"` + retiredSchemaVersion + `",`},
		{`"artifact_digest":"` + v2Digest + `"`, `"artifact_digest":"` + v1Digest + `"`},
		{`,"publisher_principal":` + string(publisherJSON), ``},
	}
	out := v2Bytes
	for i, step := range steps {
		if bytes.Count(out, []byte(step.from)) != 1 || (i == 0 && !bytes.HasPrefix(out, []byte(step.from))) {
			return nil, fmt.Errorf("the canonical claims bytes are not in the shape claims schema v2 gives them")
		}
		out = bytes.Replace(out, []byte(step.from), []byte(step.to), 1)
	}
	return out, nil
}

// verifySeal makes the checks evidence.Verify makes, on given canonical bytes.
// AGS sealed schema v1 records over the record itself, before it signed
// statements about them.
func verifySeal(seal evidence.Seal, canonical []byte, key verifier) error {
	if strings.TrimSpace(seal.KeyID) != key.keyID {
		return fmt.Errorf("sealed with key %q, not the registry's AGS key %q", strings.TrimSpace(seal.KeyID), key.keyID)
	}
	if strings.TrimSpace(seal.Algorithm) != key.algorithm {
		return fmt.Errorf("unexpected signing algorithm")
	}
	if strings.TrimSpace(seal.ContentDigest) != evidence.ContentDigest(canonical) {
		return fmt.Errorf("content digest mismatch")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seal.Signature))
	if err != nil {
		return fmt.Errorf("decode signature: %v", err)
	}
	if !ed25519.Verify(key.publicKey, canonical, signature) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

func decodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("trailing data after the JSON document")
	}
	return nil
}
