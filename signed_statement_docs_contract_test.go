package executionsubstrate_test

import (
	"slices"
	"strings"
	"testing"

	"execution-substrate/internal/contracts/signedstatement"
)

// The contract page writes out the statement AGS and EGS sign and lists its
// kinds. Both come from the code here, so neither can change alone.
func TestSignedStatementsAreDocumented(t *testing.T) {
	contracts := mustRead(t, ".docs/system_overview/contracts.md")
	section := compactDocSection(t, contracts, "### Signed statements", "### Ownership boundary")
	document := []byte("{}")
	var kinds []signedstatement.Kind
	for _, row := range []struct {
		kind   signedstatement.Kind
		about  string
		signer string
	}{
		{signedstatement.ArtifactEvidence, "the canonical aggregate evidence bytes (this section)", "AGS"},
		{signedstatement.TrustModel, "the canonical bytes of a v2 trust model, with its nonce (section 8)", "EGS"},
		{signedstatement.RuntimeTrust, "the canonical bytes of the v1 trust model's `runtime_trust` (section 8)", "EGS"},
	} {
		kinds = append(kinds, row.kind)
		statement, err := signedstatement.Bytes(row.kind, document)
		if err != nil {
			t.Fatal(err)
		}
		if len(statement) >= 256 {
			t.Errorf("the statement of the kind %s is %d bytes, not less than 256", row.kind, len(statement))
		}
		written, digest, found := strings.Cut(string(statement), "sha256:")
		if !found || len(digest) != 64+len(`"}}`) {
			t.Fatalf("no digest in %s", statement)
		}
		written = strings.Replace(written, `"kind":"`+string(row.kind)+`"`, `"kind":"<kind>"`, 1) + `sha256:<64 lowercase hex digits>"}}`
		assertContainsAll(t, "signed statements", section, "`"+written+"`",
			"| `"+string(row.kind)+"` | "+row.about+" | "+row.signer+" |")
	}
	if !slices.Equal(kinds, signedstatement.Kinds()) {
		t.Errorf("this test knows the kinds %v, and the code has %v", kinds, signedstatement.Kinds())
	}
	if rows := strings.Count(section, "| `"); rows != len(kinds) {
		t.Errorf("the table has %d kinds, want %d", rows, len(kinds))
	}
	assertContainsAll(t, "signed statements", section,
		"- AGS and EGS don't sign a document itself. They sign a short statement that says what kind of document it is about and holds the SHA-256 of the document's canonical bytes. The message is less than 256 bytes long however long the document is, so the key can lie in a store that signs only short messages (`.docs/system_overview/secret_store.md`, section 3).",
		"- The statement is compact JSON with its keys in this order (`internal/contracts/signedstatement`, `Bytes`):",
		"- The statement is not sent and not stored. Whoever checks a signature builds the document's canonical bytes from what they received, then the statement, and checks the signature over it. A signature over one kind never passes for another.",
		"- The signature is Ed25519 over the statement's bytes, in standard base64.",
		"- Before, AGS signed the canonical evidence bytes themselves. ES refuses such a record like any other whose signature does not verify. ARS keeps the first record of an `artifact_digest`, so the same artifact can be published again only into a new index: rotate the AGS signing key (section 3B) when AGS, EGS and ES are updated to this rule, and publish the artifacts again. The three are updated together, because an ES of either side of the change verifies nothing that a signer of the other side signed. `scripts/internal/revocationcarryover` still reads the older records, so that no revocation of one gets lost.")
	assertContainsAll(t, "v2 trust model", compactText(contracts), "EGS signs the statement of the kind `trust-model` about them (section 3, \"Signed statements\").")
	assertContainsAll(t, "v1 trust model", compactText(contracts), "through the statement of the kind `runtime-trust` about it (section 3, \"Signed statements\")")
	assertContainsAll(t, "shared kernel", mustRead(t, ".docs/system_overview/shared_kernel.md"),
		"| `internal/contracts/signedstatement`, the message AGS and EGS sign | `kernel-level shared contract` | One format for the statement about a document: its kind and the SHA-256 of its canonical bytes (`contracts.md`, section 3, \"Signed statements\"). | It holds the format and the list of kinds, nothing about what a document means. A new kind needs its own line in the contract. |",
		"`mount_targets` is omitted from the canonical bytes when empty, so the canonical bytes of a record from before it existed are the same.")
	assertContainsAll(t, "boundaries", mustRead(t, ".docs/system_overview/boundaries.md"), "| `internal/contracts/signedstatement` | The message that AGS and EGS sign about a document, and that ES rebuilds to check their signatures (`contracts.md`, section 3, \"Signed statements\") | The format only; each document, its canonical bytes and who may sign it stay with the contract that owns it |")
	upgrade := compactDocSection(t, mustRead(t, remoteAlphaDoc), "## Remote Service Upgrade", "## Claims Schema v2 Move")
	assertContainsAll(t, "Remote Service Upgrade", upgrade,
		"AGS, EGS and ES have to agree on what a signature is over (`contracts.md`, section 3, \"Signed statements\"). An AGS or EGS built before that rule may move to a build with it only together with the other one and ES, with a new AGS signing key and all artifacts published again. For that move it is not enough to upgrade EGS before ES. One run of this upgrade moves one service and looks only at that one, so its success does not say that ES takes what the new AGS or EGS signs.")
	assertContainsAll(t, "evidence seal", compactText(contracts), "- signature over the statement about the canonical aggregate bytes",
		"- AGS signs a statement about the canonical aggregate evidence bytes (\"Signed statements\" below), and ES reconstructs those bytes and the statement before verifying the evidence `seal`.")
}
