package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/ownerpolicy"
)

// policyUsage is how `es policy` is called.
const policyUsage = `usage: es policy draft -installation <id> -rules <file> -owner-key <role>:<name>:<public key file> -owner-key ...
       es policy draft -previous <policy file> -rules <file>
       es policy draft -previous <policy file> -owner-key <role>:<name>:<public key file> -owner-key ...
       es policy signing-input -policy <policy file> -role everyday|spare|new
       es policy install -config <es.json> -policy <policy file> -signature <role>:<file> ... [-trust-owner-key <sha256:...> ...]
       es policy show -config <es.json> [-revision <n>]`

// maxKeyFileBytes is more than the PEM file of a public key has, also of the
// longest post-quantum one, ML-DSA-87 with 3.6 KB.
const maxKeyFileBytes = 4 << 10

// RunPolicy runs a command of `es policy` with the arguments after
// `es policy`, and returns the process's exit code: 0 done, 1 refused, 2 a
// usage error (.docs/system_overview/configuration.md, "The owner policy").
// It holds no private key: the owner signs with a tool of their own. draft
// and signing-input read only the files they name, so they also run on a
// machine that has no ES. install and show need ES stopped.
func RunPolicy(args []string, stdout, stderr io.Writer) int {
	return runCommand("es policy", policyUsage, map[string]command{
		"draft":         draftCommand,
		"signing-input": signingInputCommand,
		"install":       withConfig(installCommand),
		"show":          withConfig(showCommand),
	}, args, stdout, stderr)
}

// repeated is a flag that may be given more than once.
type repeated []string

func (r *repeated) String() string { return strings.Join(*r, " ") }

func (r *repeated) Set(value string) error {
	*r = append(*r, value)
	return nil
}

// readFile reads a file of at most limit bytes that a person named.
func readFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is longer than %d bytes", path, limit)
	}
	return data, nil
}

func policySummary(document []byte, d ownerpolicy.Document) string {
	keys := make([]string, 0, len(d.OwnerKeys))
	for _, key := range d.OwnerKeys {
		keys = append(keys, fmt.Sprintf("%s (%s) %s", key.Name, key.Role, key.Fingerprint()))
	}
	return fmt.Sprintf("revision %d of the owner policy of installation %s, digest %s, owner keys: %s",
		d.Revision, d.Installation, controlstate.DigestText(ownerpolicy.Digest(document)), strings.Join(keys, ", "))
}

// draftCommand writes a new revision for the owner to read and sign: on
// stdout the policy file, on stderr what it is.
func draftCommand(flags *flag.FlagSet) func() (commandWork, error) {
	installation := flags.String("installation", "", "the installation ID that es state init printed, for revision 1")
	previous := flags.String("previous", "", "the policy file of the newest installed revision, for the revision after it")
	rules := flags.String("rules", "", "the file with the Cedar rules")
	var ownerKeys repeated
	flags.Var(&ownerKeys, "owner-key", "<role>:<name>:<file> of one owner key: role everyday or spare, and the PEM file of its public key; give every key the revision is to have")
	return func() (commandWork, error) {
		switch {
		case (*installation == "") == (*previous == ""):
			return nil, errors.New("give -installation for revision 1, or -previous for a later one")
		case *installation != "" && (*rules == "" || len(ownerKeys) == 0):
			return nil, errors.New("revision 1 needs -rules, and -owner-key for each owner key")
		case *previous != "" && (*rules == "") == (len(ownerKeys) == 0):
			return nil, errors.New("a revision changes either the rules, with -rules, or the owner keys, with -owner-key for each key it is to have")
		}
		return func(_ context.Context, stdout, stderr io.Writer) error {
			document := ownerpolicy.Document{
				Schema:       ownerpolicy.DocumentSchema{Name: ownerpolicy.SchemaName, Version: ownerpolicy.SchemaVersion},
				Installation: *installation,
				Revision:     1,
				Previous:     ownerpolicy.NoRevision,
			}
			if *previous != "" {
				data, err := readFile(*previous, ownerpolicy.MaxDocumentBytes)
				if err != nil {
					return fmt.Errorf("-previous: %w", err)
				}
				if document, err = ownerpolicy.Decode(data); err != nil {
					return fmt.Errorf("-previous %s: %w", *previous, err)
				}
				document.Revision++
				document.Previous = controlstate.DigestText(ownerpolicy.Digest(data))
			}
			if *rules != "" {
				text, err := readFile(*rules, ownerpolicy.MaxRulesBytes)
				if err != nil {
					return fmt.Errorf("-rules: %w", err)
				}
				document.Rules = string(text)
			}
			if len(ownerKeys) > 0 {
				document.OwnerKeys = nil
				for _, text := range ownerKeys {
					key, err := readOwnerKey(text)
					if err != nil {
						return fmt.Errorf("-owner-key %s: %w", text, err)
					}
					document.OwnerKeys = append(document.OwnerKeys, key)
				}
			}
			encoded, err := document.Encode()
			if err != nil {
				return err
			}
			policy, err := ownerpolicy.Load(encoded)
			if err != nil {
				return err
			}
			if _, err := stdout.Write(encoded); err != nil {
				return fmt.Errorf("write the policy: %w", err)
			}
			fmt.Fprintf(stderr, "es policy draft: %s; %d rules; read the policy file before you sign it\n", policySummary(encoded, document), policy.Rules.Count())
			warnOfFewKeys("draft", document, stderr)
			return nil
		}, nil
	}
}

// warnOfFewKeys says what two owner keys cannot do.
func warnOfFewKeys(command string, d ownerpolicy.Document, stderr io.Writer) {
	if len(d.OwnerKeys) == ownerpolicy.MinOwnerKeys {
		fmt.Fprintf(stderr, "es policy %s: warning: with %d owner keys, one lost key means that the keys can never change again: name a third\n", command, len(d.OwnerKeys))
	}
}

func readOwnerKey(text string) (ownerpolicy.OwnerKey, error) {
	fields := strings.SplitN(text, ":", 3)
	if len(fields) != 3 {
		return ownerpolicy.OwnerKey{}, errors.New("write it as <role>:<name>:<public key file>")
	}
	data, err := readFile(fields[2], maxKeyFileBytes)
	if err != nil {
		return ownerpolicy.OwnerKey{}, err
	}
	encoded, err := onePublicKeyBlock(data)
	if err != nil {
		return ownerpolicy.OwnerKey{}, err
	}
	parsed, err := x509.ParsePKIXPublicKey(encoded)
	if err != nil {
		return ownerpolicy.OwnerKey{}, fmt.Errorf("the file has no public key: %w", err)
	}
	return ownerpolicy.NewOwnerKey(fields[1], fields[0], parsed)
}

// onePublicKeyBlock gives the bytes of the one PEM block PUBLIC KEY that data
// holds, and refuses anything else in it. pem.Decode passes over a block that it
// cannot read and gives the next one, so a file with a damaged key and a good
// one would name another key than the owner sees first.
func onePublicKeyBlock(data []byte) ([]byte, error) {
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----")) || bytes.Count(data, []byte("-----BEGIN")) != 1 {
		return nil, errors.New("the file is not one PEM block PUBLIC KEY: give the public key alone")
	}
	return block.Bytes, nil
}

// signingInputCommand writes the bytes that an owner key signs. It checks the
// policy first, so that the owner is not asked to sign one that ES refuses. All
// owner keys have the one algorithm that ES takes. Once there are two, the
// person has to say which one the key has: the policy file does not name the
// present keys that sign a change of the keys.
func signingInputCommand(flags *flag.FlagSet) func() (commandWork, error) {
	path := flags.String("policy", "", "the policy file")
	role := flags.String("role", "", "the role the key signs in: everyday, spare, or new for a key that this revision adds")
	return func() (commandWork, error) {
		if *path == "" {
			return nil, errors.New("-policy is required: give the policy file")
		}
		if !slices.Contains([]string{ownerpolicy.RoleEveryday, ownerpolicy.RoleSpare, ownerpolicy.RoleNew}, *role) {
			return nil, fmt.Errorf("-role %q is not one: give everyday, spare or new", *role)
		}
		return func(_ context.Context, stdout, stderr io.Writer) error {
			document, err := readFile(*path, ownerpolicy.MaxDocumentBytes)
			if err != nil {
				return fmt.Errorf("-policy: %w", err)
			}
			policy, err := ownerpolicy.Load(document)
			if err != nil {
				return fmt.Errorf("-policy %s: %w", *path, err)
			}
			if _, err := stdout.Write(ownerpolicy.SigningInput(document, ownerpolicy.AlgorithmECDSAP384, *role)); err != nil {
				return fmt.Errorf("write the signing input: %w", err)
			}
			fmt.Fprintf(stderr, "es policy signing-input: sign these bytes with ECDSA P-384 over their SHA-384, for revision %d with the digest %s and %d rules\n",
				policy.Revision, controlstate.DigestText(policy.Digest), policy.Rules.Count())
			return nil
		}, nil
	}
}

// signatureFile is one -signature.
type signatureFile struct {
	role, path string
}

// installPolicy verifies document with signatures as the next revision of the
// policy in database, stores it, and returns the line `es policy install`
// prints, which names stateDir, the folder of database. Nobody signed for the
// keys of revision 1 but those keys themselves, so it needs trusted, the
// fingerprint of each, which the person running it compared with the owner's
// own record.
func installPolicy(ctx context.Context, database controlstate.Database, stateDir string, document []byte, signatures []signatureFile, trusted []string) (string, ownerpolicy.Document, error) {
	chain, err := controlstate.OwnerPolicyChain(ctx, database)
	if err != nil {
		return "", ownerpolicy.Document{}, err
	}
	if current, installed, ok := chain.Current(); ok && bytes.Equal(installed, document) {
		return "", ownerpolicy.Document{}, fmt.Errorf("revision %d of the owner policy is installed already", current.Revision)
	}
	var identified []ownerpolicy.Signature
	for _, file := range signatures {
		data, err := readFile(file.path, ownerpolicy.MaxSignatureBytes)
		if err != nil {
			return "", ownerpolicy.Document{}, fmt.Errorf("-signature: %w", err)
		}
		signature, err := chain.Identify(document, file.role, data)
		if err != nil {
			return "", ownerpolicy.Document{}, fmt.Errorf("-signature %s: %w", file.path, err)
		}
		identified = append(identified, signature)
	}
	_, _, later := chain.Current()
	if err := chain.Add(document, identified); err != nil {
		return "", ownerpolicy.Document{}, err
	}
	installed, _, _ := chain.Current()
	if err := checkTrustedKeys(installed, !later, trusted); err != nil {
		return "", ownerpolicy.Document{}, err
	}
	floor, err := database.Floor(ctx, controlstate.FloorOwnerPolicy)
	if err != nil {
		return "", ownerpolicy.Document{}, err
	}
	digest := ownerpolicy.Digest(document)
	// Only a restore leaves a floor above the newest revision. Until the
	// revision that took a key out is back, that key can still sign another
	// one with the same number. The digest from the owner's record tells them
	// apart.
	if installed.Revision == floor.Value && digest != floor.Digest {
		return "", ownerpolicy.Document{}, fmt.Errorf("this revision %d has the digest %s, and es state mark-restored was given %s for it: install the file from your record that has that digest", installed.Revision, controlstate.DigestText(digest), controlstate.DigestText(floor.Digest))
	}
	// An older ES may have taken rules that this one does not. A revision up to
	// the floor is one this installation had, and a restore needs them all back
	// before a new one can follow, so only a new one has to have rules that
	// this ES takes.
	_, untaken := ownerpolicy.Load(document)
	if untaken != nil && installed.Revision > floor.Value {
		return "", ownerpolicy.Document{}, untaken
	}
	stored, err := ownerpolicy.EncodeSignatures(identified)
	if err != nil {
		return "", ownerpolicy.Document{}, err
	}
	err = database.AddOwnerPolicy(ctx, controlstate.OwnerPolicyRevision{Revision: installed.Revision, Document: document, Signatures: stored}, digest)
	if errors.Is(err, controlstate.ErrStoredUnconfirmed) {
		return "", ownerpolicy.Document{}, fmt.Errorf("store revision %d: %w; find out what changed at that path, then run es policy show to see which revision ES starts under", installed.Revision, err)
	}
	if errors.Is(err, controlstate.ErrCommitUnknown) {
		return "", ownerpolicy.Document{}, fmt.Errorf("store revision %d: %w: run es policy show to see which revision is installed", installed.Revision, err)
	}
	if err != nil {
		return "", ownerpolicy.Document{}, fmt.Errorf("store revision %d: %w; nothing was installed", installed.Revision, err)
	}
	next := "start ES to put it in force, and check that its log names this revision and digest"
	switch {
	case installed.Revision < floor.Value:
		next = fmt.Sprintf("ES starts only under revision %d or a later one: install revision %d next", floor.Value, installed.Revision+1)
	case untaken != nil:
		next = fmt.Sprintf("this ES does not start under it (%v): install a revision %d that it takes", untaken, installed.Revision+1)
	}
	return fmt.Sprintf("es policy install: installed %s, in %s; %s; keep the policy file, its signatures and the number %d in your record off this host",
		policySummary(document, installed), stateDir, next, installed.Revision), installed, nil
}

func checkTrustedKeys(d ownerpolicy.Document, first bool, trusted []string) error {
	if !first {
		if len(trusted) > 0 {
			return errors.New("-trust-owner-key is only for revision 1: the keys of a later one are trusted because the present keys signed it")
		}
		return nil
	}
	var fingerprints, named []string
	for _, key := range d.OwnerKeys {
		fingerprints = append(fingerprints, key.Fingerprint())
		named = append(named, fmt.Sprintf("%s (%s) %s", key.Name, key.Role, key.Fingerprint()))
	}
	slices.Sort(trusted)
	slices.Sort(fingerprints)
	if !slices.Equal(trusted, fingerprints) {
		return fmt.Errorf("revision 1 decides whose signatures ES trusts from then on: compare each of its keys with the owner's own record and give the fingerprint of each with -trust-owner-key: %s", strings.Join(named, ", "))
	}
	return nil
}

func installCommand(flags *flag.FlagSet) func() (stateWork, error) {
	path := flags.String("policy", "", "the policy file")
	var signatureTexts, trusted repeated
	flags.Var(&signatureTexts, "signature", "<role>:<file> of one signature: the role it was made in, and the file with the signature, for ECDSA in ASN.1 form")
	flags.Var(&trusted, "trust-owner-key", "for revision 1, the fingerprint of an owner key you compared with the owner's own record; give each")
	return func() (stateWork, error) {
		if *path == "" || len(signatureTexts) == 0 {
			return nil, errors.New("give the policy file with -policy, and each signature with -signature <role>:<file>")
		}
		var signatures []signatureFile
		for _, text := range signatureTexts {
			role, file, _ := strings.Cut(text, ":")
			if role == "" || file == "" {
				return nil, fmt.Errorf("-signature %q: write it as <role>:<file>", text)
			}
			signatures = append(signatures, signatureFile{role: role, path: file})
		}
		return func(ctx context.Context, cfg config.Config, stdout, stderr io.Writer) error {
			document, err := readFile(*path, ownerpolicy.MaxDocumentBytes)
			if err != nil {
				return fmt.Errorf("-policy: %w", err)
			}
			database, err := openState(ctx, cfg)
			if err != nil {
				return err
			}
			defer database.Close()
			line, installed, err := installPolicy(ctx, database, cfg.State.Dir, document, signatures, trusted)
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, line)
			warnOfFewKeys("install", installed, stderr)
			return nil
		}, nil
	}
}

// showCommand writes an installed revision's policy file on stdout and what
// it is on stderr.
func showCommand(flags *flag.FlagSet) func() (stateWork, error) {
	text := flags.String("revision", "", "the revision to show; without it, the newest")
	return func() (stateWork, error) {
		wanted := int64(0)
		if *text != "" {
			var err error
			if wanted, err = parseNumber("-revision", *text, 1, "a revision"); err != nil {
				return nil, err
			}
		}
		return func(ctx context.Context, cfg config.Config, stdout, stderr io.Writer) error {
			database, err := openState(ctx, cfg)
			if err != nil {
				return err
			}
			defer database.Close()
			return showPolicy(ctx, database, cfg.State.Dir, wanted, stdout, stderr)
		}, nil
	}
}

// showPolicy writes the policy file of revision wanted in database, or of the
// newest one when wanted is 0, on stdout and what it is on stderr. Of the newest
// one it says whether this ES takes it, by the check that a start asks. It only
// reads, so a start can still fail where it writes the floor again.
// stateDir is the folder of database, for what it says.
func showPolicy(ctx context.Context, database controlstate.Database, stateDir string, wanted int64, stdout, stderr io.Writer) error {
	chain, err := controlstate.OwnerPolicyChain(ctx, database)
	if err != nil {
		return err
	}
	floor, err := database.Floor(ctx, controlstate.FloorOwnerPolicy)
	if err != nil {
		return err
	}
	newest, _, ok := chain.Current()
	if !ok && floor.Value > 0 {
		return fmt.Errorf("no owner policy is installed, and installation %s has had revision %d: install its revisions from 1 on again, from the owner's record, with es policy install", chain.Installation(), floor.Value)
	}
	if !ok {
		return fmt.Errorf("no owner policy is installed: make revision 1 with es policy draft -installation %s", chain.Installation())
	}
	if wanted == 0 {
		wanted = newest.Revision
	}
	if wanted > newest.Revision {
		return fmt.Errorf("revision %d is not installed: the newest is %d", wanted, newest.Revision)
	}
	var document []byte
	if err := database.OwnerPolicyRevisions(ctx, func(stored controlstate.OwnerPolicyRevision) error {
		if stored.Revision == wanted {
			document = stored.Document
		}
		return nil
	}); err != nil {
		return err
	}
	shown, err := ownerpolicy.Decode(document)
	if err != nil {
		return err
	}
	if _, err := stdout.Write(document); err != nil {
		return fmt.Errorf("write the policy: %w", err)
	}
	place := "the newest one installed, and this ES takes it"
	if shown.Revision != newest.Revision {
		place = fmt.Sprintf("not in force: the newest one installed is %d", newest.Revision)
	} else if _, err := controlstate.OwnerPolicyToStart(chain, floor, stateDir); err != nil {
		place = fmt.Sprintf("the newest one installed, but this ES does not start under it: %v", err)
	}
	fmt.Fprintf(stderr, "es policy show: %s; %s\n", policySummary(document, shown), place)
	return nil
}
