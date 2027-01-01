package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	egscontract "execution-substrate/egs/contract"
)

// carriedOverRevocations is the list of a host whose two schema v1
// revocations are carried over.
var carriedOverRevocations = []string{operatorV1Digest, controlPlaneV1Digest, operatorV2Digest, controlPlaneV2Digest}

const notInEffectVerdict = "carried over, but not in effect: restart EGS and then ES (step 3 of the Revoke runbook), and run this again"

// linesWithPrefix returns the lines of out that start with prefix.
func linesWithPrefix(out, prefix string) []string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestIsInEffectOnlyOnceEGSServesTheListAndESStartedAfterIt is red-team 14
// of PR #99, RT99-1: EGS reads egs.json only when it starts, and ES fetches
// EGS's list only when it starts, so digests added to egs.json are not in
// effect until EGS and then ES restart. The command must not exit 0 before.
func TestIsInEffectOnlyOnceEGSServesTheListAndESStartedAfterIt(t *testing.T) {
	if systemctlPath != "/usr/bin/systemctl" {
		t.Fatalf("the command asks %s, want /usr/bin/systemctl", systemctlPath)
	}
	f := newFixture(t)
	f.revoke(operatorV1Digest, controlPlaneV1Digest)
	if code, out, _ := f.run(); code != 1 || len(linesWithPrefix(out, "to add: ")) != 2 || len(linesWithPrefix(out, "not served: ")) != 0 {
		t.Fatalf("exit %d, want 1 with two digests to add and every revoked digest served:\n%s", code, out)
	}

	// The operator adds the two digests but restarts nothing.
	f.writeRevoked(carriedOverRevocations...)
	code, out, errOut := f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("added but not restarted: exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	requireLines(t, out,
		"carried over: "+operatorV1Digest+" -> "+operatorV2Digest+" (publisher "+operatorPrincipal+", registry current)",
		"not served: "+operatorV2Digest+" is in egs.json, but the list EGS serves does not hold it",
		"not served: "+controlPlaneV2Digest+" is in egs.json, but the list EGS serves does not hold it",
		"revoked artifact digests: 4; carried over: 2; already claims schema v2: 0; to add: 0; not found: 0; lapse allowed: 0; refused: 0; not served: 2",
		notInEffectVerdict,
	)
	if got := linesWithPrefix(out, "not served: "); len(got) != 2 {
		t.Fatalf("want exactly the two added digests not served, got %q", got)
	}

	// Restarting ES alone fetches EGS's old list again.
	f.restartES()
	if code, out, _ = f.run(); code != 1 || len(linesWithPrefix(out, "not served: ")) != 2 {
		t.Fatalf("only ES restarted: exit %d, want 1 and two digests not served:\n%s", code, out)
	}

	// EGS restarted after ES: EGS serves them, ES still holds the old list.
	f.restartEGS()
	code, out, _ = f.run()
	if code != 1 || len(linesWithPrefix(out, "not served: ")) != 0 {
		t.Fatalf("EGS restarted after ES: exit %d, want 1 and nothing unserved:\n%s", code, out)
	}
	requireLines(t, out, "not in effect: es.service started before egs.service, so ES may hold an older list than EGS serves", notInEffectVerdict)

	f.restartES()
	code, out, _ = f.run()
	if code != 0 || len(linesWithPrefix(out, "not in effect: ")) != 0 {
		t.Fatalf("EGS and then ES restarted: exit %d, want 0:\n%s", code, out)
	}
	requireLines(t, out, "every revoked artifact digest is carried over to claims schema v2 and in effect")

	// ES and EGS started at the same moment: no order is proven.
	f.writeUnit(egsUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=500\n")
	f.writeUnit(esUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=500\n")
	if code, out, _ = f.run(); code != 1 || len(linesWithPrefix(out, "not in effect: es.service started before egs.service")) != 1 {
		t.Fatalf("same start time: exit %d, want 1:\n%s", code, out)
	}
	f.writeUnit(esUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=501\n")
	logPath := filepath.Join(f.dir, "systemctl.log")
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if code, out, _ = f.run(); code != 0 {
		t.Fatalf("ES one microsecond after EGS: exit %d, want 0:\n%s", code, out)
	}

	// Each unit is asked for before EGS is asked for its list, and again after.
	ask := "show --property=ActiveState --property=ExecMainStartTimestampMonotonic "
	want := ask + egsUnit + "\n" + ask + esUnit + "\n" + ask + egsUnit + "\n" + ask + esUnit + "\n"
	if log := string(mustRead(t, logPath)); log != want {
		t.Fatalf("systemctl was asked:\n%s\nwant:\n%s", log, want)
	}
}

// TestIsNotInEffectWhenEGSOrESChangesWhileItRuns is check 04 of PR #99,
// F04-1: the command reads both units' state, then asks EGS for its list. An
// EGS that restarts in between serves a list ES never fetched, and an ES that
// stops in between holds none, so both units' state is read again after EGS
// answers and must be unchanged.
func TestIsNotInEffectWhenEGSOrESChangesWhileItRuns(t *testing.T) {
	t.Run("EGS restarts", func(t *testing.T) {
		f := newFixture(t)
		f.revoke()
		f.keepEGSPort()
		// The operator adds the carried-over digests and restarts nothing.
		f.writeRevoked(carriedOverRevocations...)
		if code, out, _ := f.run(); code != 1 || len(linesWithPrefix(out, "not served: ")) != 4 {
			t.Fatalf("baseline: exit %d, want 1 with four digests not served:\n%s", code, out)
		}

		// EGS restarts (systemd restarting it, or step 3 from another
		// terminal) after the command read both units, before it asks EGS.
		waitPaused, resume := f.pauseAfter(esUnit, 1)
		code, out, errOut := f.runWhilePaused(waitPaused, func() {
			f.restartEGS()
			resume()
		})
		if code != 1 || errOut != "" {
			t.Fatalf("EGS restarted while the command ran: exit %d, stderr %q, want 1:\n%s", code, errOut, out)
		}
		requireLines(t, out,
			"not in effect: egs.service restarted or changed state while this command ran, so the list EGS served may not be the one ES holds",
			"revoked artifact digests: 4; carried over: 2; already claims schema v2: 0; to add: 0; not found: 0; lapse allowed: 0; refused: 0; not served: 0",
			notInEffectVerdict,
		)
		if got := linesWithPrefix(out, "not in effect: "); len(got) != 1 {
			t.Fatalf("want one not in effect line, got %q", got)
		}

		// Asked again: ES started before the EGS that serves the digests.
		code, out, _ = f.run()
		if code != 1 {
			t.Fatalf("asked again: exit %d, want 1:\n%s", code, out)
		}
		requireLines(t, out, "not in effect: es.service started before egs.service, so ES may hold an older list than EGS serves")
		f.restartES()
		if code, out, _ = f.run(); code != 0 {
			t.Fatalf("ES restarted after EGS: exit %d, want 0:\n%s", code, out)
		}
	})

	// Check 05 of PR #99, F05-1: the second read must come after EGS has
	// answered. An EGS that restarts after the second read is not seen by
	// it, so the list read must be the one of the EGS both reads saw: the old
	// one, which does not serve the digests. With the second read before EGS
	// is asked, the command would read the new EGS's list and exit 0.
	// Check 06 of PR #99, F06-1: each unit's second read must come after EGS
	// has answered, so the restart is made after the second read of either.
	for _, unit := range []string{egsUnit, esUnit} {
		t.Run("EGS restarts after the second read of "+unit, func(t *testing.T) {
			f := newFixture(t)
			f.revoke()
			f.keepEGSPort()
			f.writeRevoked(carriedOverRevocations...)
			waitPaused, resume := f.pauseAfter(unit, 2)
			code, out, errOut := f.runWhilePaused(waitPaused, func() {
				f.restartEGS()
				resume()
			})
			if code != 1 || errOut != "" {
				t.Fatalf("EGS restarted after the second read of %s: exit %d, stderr %q, want 1:\n%s", unit, code, errOut, out)
			}
			if got := linesWithPrefix(out, "not served: "); len(got) != 4 {
				t.Fatalf("want the four digests not served (the EGS both reads saw answered), got %q:\n%s", got, out)
			}
			if got := linesWithPrefix(out, "not in effect: "); len(got) != 0 {
				t.Fatalf("the restart came after the second read, so no read saw it, got %q", got)
			}
		})
	}

	t.Run("ES stops", func(t *testing.T) {
		f := newFixture(t)
		f.revoke(carriedOverRevocations...)
		f.writeUnit(egsUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=100\n")
		f.writeUnit(esUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=200\n")
		if code, out, _ := f.run(); code != 0 {
			t.Fatalf("baseline: exit %d, want 0:\n%s", code, out)
		}
		// ES's main process exits; systemd keeps the time it started.
		waitPaused, resume := f.pauseAfter(esUnit, 1)
		code, out, _ := f.runWhilePaused(waitPaused, func() {
			f.writeUnit(esUnit, "ActiveState=failed\nExecMainStartTimestampMonotonic=200\n")
			resume()
		})
		if code != 1 {
			t.Fatalf("ES stopped while the command ran: exit %d, want 1:\n%s", code, out)
		}
		requireLines(t, out,
			"not in effect: es.service restarted or changed state while this command ran, so the list EGS served may not be the one ES holds",
			notInEffectVerdict,
		)
		code, out, _ = f.run()
		if code != 1 {
			t.Fatalf("asked again: exit %d, want 1:\n%s", code, out)
		}
		requireLines(t, out, "not in effect: es.service is failed, not active")
	})
}

// TestIsNotInEffectWhileARevokedDigestItDidNotDeriveIsNotServed is check 04
// of PR #99, F04-2: every revoked digest in egs.json must be served, not only
// the digests the command derived.
func TestIsNotInEffectWhileARevokedDigestItDidNotDeriveIsNotServed(t *testing.T) {
	t.Run("rollback, a record already in claims schema v1", func(t *testing.T) {
		f := newFixture(t)
		f.revoke(controlPlaneV1Digest)
		if code, out, _ := f.run("-rollback"); code != 0 {
			t.Fatalf("baseline: exit %d, want 0:\n%s", code, out)
		}
		f.writeRevoked(controlPlaneV1Digest, operatorV1Digest)
		code, out, _ := f.run("-rollback")
		requireLines(t, out,
			"already claims schema v1: "+operatorV1Digest,
			"not served: "+operatorV1Digest+" is in egs.json, but the list EGS serves does not hold it",
		)
		if code != 1 {
			t.Fatalf("already-v1 digest added with no restart: exit %d, want 1:\n%s", code, out)
		}
	})

	t.Run("move, a digest named with -allow-lapse, listed first", func(t *testing.T) {
		f := newFixture(t)
		f.revoke(carriedOverRevocations...)
		f.writeRevoked(append([]string{unknownDigest}, carriedOverRevocations...)...)
		code, out, _ := f.run("-allow-lapse", unknownDigest)
		requireLines(t, out,
			"lapse allowed: "+unknownDigest+" is in no registry index read; its revocation matches nothing after the upgrade",
			"not served: "+unknownDigest+" is in egs.json, but the list EGS serves does not hold it",
		)
		if got := linesWithPrefix(out, "not served: "); len(got) != 1 {
			t.Fatalf("want only the lapse-allowed digest not served, got %q", got)
		}
		if code != 1 {
			t.Fatalf("lapse-allowed digest added first with no restart: exit %d, want 1:\n%s", code, out)
		}
	})
}

func TestIsNotInEffectWhileEGSOrESIsNotActive(t *testing.T) {
	f := newFixture(t)
	f.revoke(carriedOverRevocations...)
	if code, out, _ := f.run(); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}

	f.setUnit(esUnit, "failed")
	code, out, _ := f.run()
	if code != 1 {
		t.Fatalf("ES failed: exit %d, want 1:\n%s", code, out)
	}
	if got := linesWithPrefix(out, "not in effect: "); len(got) != 1 || got[0] != "not in effect: es.service is failed, not active" {
		t.Fatalf("ES failed: got %q:\n%s", got, out)
	}
	requireLines(t, out, notInEffectVerdict)

	// A failed ES does not stop the command from asking EGS whether it serves
	// every revoked digest, and its old start time is not compared with
	// EGS's while it is not active.
	f.writeRevoked(append(carriedOverRevocations, unknownDigest)...)
	f.writeUnit(egsUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=200\n")
	f.writeUnit(esUnit, "ActiveState=failed\nExecMainStartTimestampMonotonic=100\n")
	code, out, errOut := f.run("-allow-lapse", unknownDigest)
	if code != 1 || errOut != "" {
		t.Fatalf("ES failed beside an unserved digest: exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	if got := linesWithPrefix(out, "not in effect: "); len(got) != 1 || got[0] != "not in effect: es.service is failed, not active" {
		t.Fatalf("ES failed beside an unserved digest: got %q:\n%s", got, out)
	}
	requireLines(t, out,
		"not served: "+unknownDigest+" is in egs.json, but the list EGS serves does not hold it",
		notInEffectVerdict,
	)
	f.writeRevoked(carriedOverRevocations...)

	// A stopped EGS is not asked: the answer would be an error, and the
	// command says what is not in effect instead.
	f.restartES()
	f.stopEGS()
	f.setUnit(egsUnit, "inactive")
	code, out, errOut = f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("EGS stopped: exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	if got := linesWithPrefix(out, "not in effect: "); len(got) != 1 || got[0] != "not in effect: egs.service is inactive, not active" {
		t.Fatalf("EGS stopped: got %q:\n%s", got, out)
	}
	requireLines(t, out, notInEffectVerdict)

	// A unit that was never started has no start time: inactive with start
	// time 0 is not active, not an error.
	f.writeUnit(egsUnit, "ActiveState=inactive\nExecMainStartTimestampMonotonic=0\n")
	code, out, errOut = f.run()
	if code != 1 || errOut != "" {
		t.Fatalf("EGS never started: exit %d, stderr %q, want 1:\n%s", code, errOut, out)
	}
	if got := linesWithPrefix(out, "not in effect: "); len(got) != 1 || got[0] != "not in effect: egs.service is inactive, not active" {
		t.Fatalf("EGS never started: got %q:\n%s", got, out)
	}
	requireLines(t, out, notInEffectVerdict)
}

// egsAnswer is a v2 trust-model answer in EGS's shape to a request with
// nonce, holding the fixture's egs.json list under its update_revision. Its
// signature is not EGS's: the command does not check it (servedRevocations).
func (f *fixture) egsAnswer(nonce string, extra map[string]any) map[string]any {
	f.t.Helper()
	var config map[string]any
	if err := json.Unmarshal(mustRead(f.t, f.egsPath), &config); err != nil {
		f.t.Fatal(err)
	}
	answer := map[string]any{
		"trust_model": map[string]any{
			"format":        egscontract.NoncedTrustModelFormat,
			"nonce":         nonce,
			"runtime_trust": config["runtime_trust"],
			"sequence":      config["publication"].(map[string]any)["update_revision"],
		},
		"algorithm": "ed25519",
		"key_id":    egsSignerKeyID,
		"signature": "c2lnbmF0dXJl",
	}
	for key, value := range extra {
		answer[key] = value
	}
	return answer
}

func TestRefusesUnitStatesAndEGSAnswersItCannotRead(t *testing.T) {
	// answer serves body(nonce) for each request, nonce being the one the
	// request sent.
	answer := func(f *fixture, body func(nonce string) []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != egscontract.NoncedTrustModelPath || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].URIs[0].String() != esCallerID {
				http.Error(w, "unexpected request", http.StatusTeapot)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body(r.URL.Query().Get(egscontract.NoncedTrustModelNonceParameter)))
		}
	}
	// shaped is the fake answer to each nonce, changed by change.
	shaped := func(f *fixture, change func(nonce string, answer map[string]any)) func(string) []byte {
		return func(nonce string) []byte {
			body := f.egsAnswer(nonce, nil)
			if change != nil {
				change(nonce, body)
			}
			return mustMarshal(t, body)
		}
	}
	cases := []struct {
		name   string
		change func(f *fixture)
		want   string
	}{
		{"no EGS URL in es.json", func(f *fixture) { f.changeESConfig(func(egs map[string]any) { delete(egs, "base_url") }) }, "dependencies.execution_governance.base_url is required"},
		{"an http EGS URL", func(f *fixture) {
			f.changeESConfig(func(egs map[string]any) {
				egs["base_url"] = strings.Replace(egs["base_url"].(string), "https:", "http:", 1)
			})
		}, "dependencies.execution_governance.base_url must be a valid absolute https URL"},
		{"no server name", func(f *fixture) { f.changeESConfig(func(egs map[string]any) { egs["server_name"] = " " }) }, "dependencies.execution_governance.server_name is required"},
		{"no client key", func(f *fixture) { f.changeESConfig(func(egs map[string]any) { delete(egs, "client_key_file") }) }, "dependencies.execution_governance.client_key_file is required"},
		{"no timeout", func(f *fixture) { f.changeESConfig(func(egs map[string]any) { egs["timeout_seconds"] = 0 }) }, "dependencies.execution_governance.timeout_seconds must be greater than 0"},
		{"ES's client key missing", func(f *fixture) { os.Remove(f.pki.esKeyPath) }, "ask EGS for its list: load ES's client certificate"},
		{"a root CA file that cannot be read", func(f *fixture) {
			f.changeESConfig(func(egs map[string]any) { egs["root_ca_file"] = filepath.Join(f.dir, "missing-ca.pem") })
		}, "ask EGS for its list: read the root CA: open "},
		{"a root CA file without a certificate", func(f *fixture) {
			f.changeESConfig(func(egs map[string]any) { egs["root_ca_file"] = f.pki.esKeyPath })
		}, "holds no certificate"},
		{"a caller EGS refuses", func(f *fixture) {
			f.changeESConfig(func(egs map[string]any) {
				egs["client_cert_file"], egs["client_key_file"] = f.pki.otherCertPath, f.pki.otherKeyPath
			})
		}, "ask EGS for its list: EGS answered 403"},
		{"a server name EGS's certificate does not hold", func(f *fixture) {
			f.changeESConfig(func(egs map[string]any) { egs["server_name"] = "server.artifact-registry.internal" })
		}, "ask EGS for its list: "},
		{"EGS not listening", func(f *fixture) { f.stopEGS() }, "ask EGS for its list: "},
		{"an answer with a field ES does not read", func(f *fixture) {
			f.serveAsEGS(answer(f, shaped(f, func(_ string, a map[string]any) { a["revoked_artifacts"] = []string{} })))
		}, `ask EGS for its list: decode the answer: json: unknown field "revoked_artifacts"`},
		{"an answer with trailing data", func(f *fixture) {
			f.serveAsEGS(answer(f, func(nonce string) []byte { return append(shaped(f, nil)(nonce), []byte("{}")...) }))
		}, "ask EGS for its list: decode the answer: trailing data"},
		{"an answer that ends before its Content-Length", func(f *fixture) {
			f.serveAsEGS(func(w http.ResponseWriter, r *http.Request) {
				body := shaped(f, nil)(r.URL.Query().Get(egscontract.NoncedTrustModelNonceParameter))
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", strconv.Itoa(len(body)+1))
				_, _ = w.Write(body)
			})
		}, "ask EGS for its list: read the answer: unexpected EOF"},
		{"an answer larger than ES reads", func(f *fixture) {
			f.serveAsEGS(answer(f, func(nonce string) []byte {
				body := shaped(f, nil)(nonce)
				return append(body, []byte(strings.Repeat(" ", maxTrustModelBytes+1-len(body)))...)
			}))
		}, "ask EGS for its list: the answer is larger than 262144 bytes"},
		{"an answer whose list EGS would refuse", func(f *fixture) {
			f.serveAsEGS(answer(f, shaped(f, func(_ string, a map[string]any) {
				a["trust_model"].(map[string]any)["runtime_trust"].(map[string]any)["artifact_policy"] = map[string]any{"revoked_artifacts": []string{strings.ToUpper(operatorV1Digest)}}
			})))
		}, "ask EGS for its list: "},
		{"an answer to another nonce", func(f *fixture) {
			f.serveAsEGS(answer(f, shaped(f, func(_ string, a map[string]any) { a["trust_model"].(map[string]any)["nonce"] = strings.Repeat("A", 43) })))
		}, "ask EGS for its list: EGS answered another nonce"},
		{"an answer in another format", func(f *fixture) {
			f.serveAsEGS(answer(f, shaped(f, func(_ string, a map[string]any) {
				a["trust_model"].(map[string]any)["format"] = "execution-substrate.egs-trust-model/v1"
			})))
		}, "ask EGS for its list: trust model format must be"},
		{"an answer under sequence 0", func(f *fixture) {
			f.serveAsEGS(answer(f, shaped(f, func(_ string, a map[string]any) { a["trust_model"].(map[string]any)["sequence"] = 0 })))
		}, "ask EGS for its list: trust model sequence must be between 1 and"},
		{"a v1 answer", func(f *fixture) {
			f.serveAsEGS(answer(f, shaped(f, func(_ string, a map[string]any) {
				a["runtime_trust"] = a["trust_model"].(map[string]any)["runtime_trust"]
				delete(a, "trust_model")
			})))
		}, `ask EGS for its list: decode the answer: json: unknown field "runtime_trust"`},
		{"an EGS without the v2 trust route", func(f *fixture) {
			f.serveAsEGS(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
		}, "ask EGS for its list: EGS does not serve GET /v2/trust-model (it answered 404); upgrade EGS to a build that serves it, then run the command again"},
		{"a redirect", func(f *fixture) {
			f.serveAsEGS(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) })
		}, "ask EGS for its list: EGS answered 302"},
		{"no systemctl", func(f *fixture) { systemctlPath = filepath.Join(f.dir, "bin", "missing") }, "systemctl show egs.service: "},
		{"a third property", func(f *fixture) {
			f.writeUnit(esUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=900\nSubState=running\n")
		}, "systemctl show es.service: want ActiveState and ExecMainStartTimestampMonotonic, got 3 lines"},
		{"a property twice", func(f *fixture) {
			f.writeUnit(egsUnit, "ActiveState=active\nActiveState=active\nExecMainStartTimestampMonotonic=900\n")
		}, `systemctl show egs.service: unexpected line "ActiveState=active"`},
		{"a line without a value", func(f *fixture) {
			f.writeUnit(egsUnit, "ActiveState=active\nExecMainStartTimestampMonotonic\n")
		}, `systemctl show egs.service: unexpected line "ExecMainStartTimestampMonotonic"`},
		{"a start time that is not a number", func(f *fixture) {
			f.writeUnit(esUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=soon\n")
		}, `systemctl show es.service: ExecMainStartTimestampMonotonic "soon" is not a number`},
		{"an active unit without a start time", func(f *fixture) {
			f.writeUnit(egsUnit, "ActiveState=active\nExecMainStartTimestampMonotonic=0\n")
		}, "systemctl show egs.service: the unit is active, but ExecMainStartTimestampMonotonic is 0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(carriedOverRevocations...)
			tc.change(f)
			code, out, errOut := f.run()
			t.Logf("%s: exit %d, stderr %q", tc.name, code, errOut)
			if code != 2 || !strings.Contains(errOut, tc.want) || out != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 2, no stdout and %q", code, out, errOut, tc.want)
			}
		})
	}

	// The stand-in answer is one the command reads: each case above fails
	// for its one change.
	f := newFixture(t)
	f.revoke(carriedOverRevocations...)
	f.serveAsEGS(answer(f, shaped(f, nil)))
	if code, out, errOut := f.run(); code != 0 {
		t.Fatalf("the stand-in EGS's own answer: exit %d, stderr %q:\n%s", code, errOut, out)
	}
}

// TestStopsWhenTheSecondReadOfAUnitFails is check 05 of PR #99, O05-1: when
// systemctl fails on the second read of a unit, after EGS answered, the
// command cannot tell whether the unit changed, so it stops with exit 2 and
// prints nothing on standard output.
func TestStopsWhenTheSecondReadOfAUnitFails(t *testing.T) {
	for _, unit := range []string{egsUnit, esUnit} {
		t.Run(unit, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(carriedOverRevocations...)
			if code, out, _ := f.run(); code != 0 {
				t.Fatalf("baseline: exit %d, want 0:\n%s", code, out)
			}
			f.failOn(unit, 2)
			code, out, errOut := f.run()
			if code != 2 || out != "" {
				t.Fatalf("second read of %s failed: exit %d, stdout %q, want 2 and nothing:\n%s", unit, code, out, errOut)
			}
			if want := "revocationcarryover: systemctl show " + unit + ": exit status 1: Failed to connect to bus: No such file or directory\n" + stopped + "\n"; errOut != want {
				t.Fatalf("stderr %q, want %q", errOut, want)
			}
		})
	}
}
