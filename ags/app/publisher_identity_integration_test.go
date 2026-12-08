package app_test

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	arscontract "execution-substrate/ars/contract"
	"execution-substrate/internal/contracts/evidence"
)

// Box runs 59/60 (finding F1): the artifact digest did not name the
// publisher, so the registry bound an artifact to whoever registered it first.
// A second caller could not publish the same payload, type and intent, and a
// caller who published first held that digest for every other publisher. In
// claims schema v2 the publisher is part of the digest. Through the real AGS
// and ARS: two publishers of the same request get their own artifacts, each
// record names its own publisher, and the only remaining conflict is a
// publisher's own variant of its own artifact.
func TestTwoPublishersOfTheSameRequestGetTheirOwnArtifacts(t *testing.T) {
	stack := startDependencyStackWithAGSAllowedCallers(t, []string{"user/alice", "user/mallory"})
	defer stack.shutdownAll(t)

	publish := func(caller string, mutate func(map[string]any)) (int, publishResponse, string) {
		t.Helper()
		response := publishArtifactRequest(t, stack, caller, false, mutate)
		defer response.Body.Close()
		body := mustReadBody(t, response.Body)
		var decoded publishResponse
		if response.StatusCode == http.StatusOK {
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatalf("decode publish response of %s: %v", caller, err)
			}
		}
		return response.StatusCode, decoded, strings.TrimSpace(string(body))
	}

	// Mallory publishes first, as a squatter would.
	status, mallory, body := publish("user/mallory", nil)
	if status != http.StatusOK {
		t.Fatalf("mallory's publish: %d %s", status, body)
	}
	// Alice publishes the same payload, type and intent: her own artifact,
	// not a conflict with Mallory's.
	status, alice, body := publish("user/alice", nil)
	if status != http.StatusOK {
		t.Fatalf("alice's publish of the same request after mallory: %d %s", status, body)
	}
	if alice.ArtifactDigest == mallory.ArtifactDigest {
		t.Fatalf("two publishers of the same request share the artifact digest %s", alice.ArtifactDigest)
	}
	if alice.PayloadDigest != mallory.PayloadDigest {
		t.Fatalf("the same payload must keep one payload digest: %s and %s", alice.PayloadDigest, mallory.PayloadDigest)
	}

	entries := readArtifactIndex(t, stack)
	for _, published := range []struct {
		principal string
		response  publishResponse
	}{
		{"spiffe://execution.internal/user/alice", alice},
		{"spiffe://execution.internal/user/mallory", mallory},
	} {
		entry, ok := entries[published.response.ArtifactDigest]
		if !ok {
			t.Fatalf("the registry holds no record of %s's artifact %s", published.principal, published.response.ArtifactDigest)
		}
		var discovery arscontract.ArtifactDiscovery
		readJSONBlob(t, stack.rootDir, entry.DiscoveryDigest, &discovery)
		var artifactEvidence evidence.ArtifactEvidence
		readJSONBlob(t, stack.rootDir, discovery.Evidence.Digest, &artifactEvidence)
		if artifactEvidence.Claims.SchemaVersion != "v2" {
			t.Fatalf("%s's record has claims schema %q, want v2", published.principal, artifactEvidence.Claims.SchemaVersion)
		}
		identity := artifactEvidence.Claims.Package.Identity
		if identity.PublisherPrincipal != published.principal || artifactEvidence.Claims.Package.Publication.Invoker.Principal != published.principal {
			t.Fatalf("%s's record names publisher %q and invoker %q", published.principal, identity.PublisherPrincipal, artifactEvidence.Claims.Package.Publication.Invoker.Principal)
		}
		derived, err := evidence.DeriveArtifactDigest(identity.PayloadDigest, identity.ArtifactType, identity.IntentDigest, published.principal)
		if err != nil || derived != published.response.ArtifactDigest || identity.ArtifactDigest != derived {
			t.Fatalf("%s's artifact digest %s is not the v2 digest %s of its identity: %v", published.principal, published.response.ArtifactDigest, derived, err)
		}
		if err := artifactEvidence.Claims.Validate(); err != nil {
			t.Fatalf("%s's record does not validate: %v", published.principal, err)
		}
	}

	// The same request again from the same publisher is the same artifact.
	status, again, body := publish("user/alice", nil)
	if status != http.StatusOK || again.ArtifactDigest != alice.ArtifactDigest || again.EvidenceDigest != alice.EvidenceDigest {
		t.Fatalf("alice publishing the same request again: %d %s (digest %s, want %s)", status, body, again.ArtifactDigest, alice.ArtifactDigest)
	}

	// A variant with other claims under the same intent conflicts only with
	// the publisher's own earlier publication.
	variant := func(request map[string]any) {
		request["publication"].(map[string]any)["build_log_digest"] = labeledDigest("e1")
	}
	response := publishArtifactRequest(t, stack, "user/alice", false, variant)
	assertPublishError(t, response, http.StatusConflict, "artifact_fact_conflict")
	response.Body.Close()
	status, malloryVariantAfterAlice, body := publish("user/mallory", func(request map[string]any) {
		request["publication"].(map[string]any)["build_log_digest"] = labeledDigest("e2")
	})
	if status != http.StatusConflict {
		t.Fatalf("mallory's variant of her own artifact: %d %s %+v, want 409", status, body, malloryVariantAfterAlice)
	}

	// Nothing above changed either publisher's record.
	after := readArtifactIndex(t, stack)
	for _, digest := range []string{alice.ArtifactDigest, mallory.ArtifactDigest} {
		if after[digest] != entries[digest] {
			t.Fatalf("the record of %s changed: %+v, was %+v", digest, after[digest], entries[digest])
		}
	}
	if len(after) != 2 {
		t.Fatalf("the registry holds %d records, want the two publishers' artifacts", len(after))
	}
}

// artifactIndexEntry is the shape of one entry of ARS's index file, read
// here as data: AGS tests reach ARS only through its contract, app and
// config packages (service_layout_test.go).
type artifactIndexEntry struct {
	ArtifactDigest   string `json:"artifact_digest"`
	DiscoveryDigest  string `json:"discovery_digest"`
	DescriptorDigest string `json:"descriptor_digest"`
	CreatedAt        string `json:"created_at"`
}

func readArtifactIndex(t *testing.T, stack *publishedStack) map[string]artifactIndexEntry {
	t.Helper()
	data, err := os.ReadFile(stack.indexPath)
	if err != nil {
		t.Fatalf("read artifact index: %v", err)
	}
	var entries map[string]artifactIndexEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatalf("decode artifact index: %v", err)
	}
	return entries
}
