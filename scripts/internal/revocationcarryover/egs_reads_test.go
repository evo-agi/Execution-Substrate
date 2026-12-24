package main

// Tests adopted from red-team D of PR #122. TestReadsEGSJSONAsEGSDoes pins
// that the command reads the revocation list from egs.json as EGS reads it,
// whatever key spellings the file holds, until EGS's loader refuses such
// files (backlog: EGS's loader accepts case-variant and repeated keys).
// TestEGSAnswersBeyondThePackagesTable adds answers to the package's own
// table of EGS answers. TestInEffectIsSaidOfTheEGSThatESJSONNames pins a
// known limit (RT122-2, backlog): the command asks the EGS that es.json
// names, not the one egs.service runs. The red-team's proxy probe is not
// adopted: Go reads the proxy variables once per process, so it holds only
// when run alone; TestBuildsItsEGSClientWithTheFieldsESSets pins the
// transport the command builds, which sets no proxy.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	egsapp "execution-substrate/egs/app"
	egsconfig "execution-substrate/egs/config"
	egscontract "execution-substrate/egs/contract"
)

// TestReadsEGSJSONAsEGSDoes: the command reads runtime_trust from egs.json
// with json.Unmarshal; EGS reads the whole file with its own loader. For
// each spelling EGS starts from, the command reads the list EGS would serve
// (red-team D of PR #122, hypothesis 4).
func TestReadsEGSJSONAsEGSDoes(t *testing.T) {
	f := newFixture(t)
	f.writeRevoked(operatorV1Digest)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(mustRead(t, f.egsPath), &doc); err != nil {
		t.Fatal(err)
	}
	// The document's other members, then runtime_trust written by hand.
	head := "{"
	for _, key := range []string{"http", "tls", "security", "signer", "secret_store", "publication"} {
		head += `"` + key + `":` + string(doc[key]) + ","
	}
	signers := `"signer_policy":{"allowed_signers":["` + f.keyID + `"],"revoked_signers":[]}`
	with := `{` + signers + `,"artifact_policy":{"revoked_artifacts":["` + operatorV1Digest + `"]}}`
	without := `{` + signers + `,"artifact_policy":{"revoked_artifacts":[]}}`
	other := `{` + signers + `,"artifact_policy":{"revoked_artifacts":["` + controlPlaneV1Digest + `"]}}`

	for _, row := range []struct{ name, raw string }{
		{"control", head + `"runtime_trust":` + with + `}`},
		{"Runtime_Trust after runtime_trust", head + `"runtime_trust":` + with + `,"Runtime_Trust":` + without + `}`},
		{"Runtime_Trust before runtime_trust", head + `"Runtime_Trust":` + without + `,"runtime_trust":` + with + `}`},
		{"RUNTIME_TRUST alone", head + `"RUNTIME_TRUST":` + with + `}`},
		{"runtime_trust twice, the second without artifact_policy", head + `"runtime_trust":` + with + `,"runtime_trust":{` + signers + `}}`},
		{"runtime_trust twice, the second with another list", head + `"runtime_trust":` + with + `,"runtime_trust":` + other + `}`},
		{"Revoked_Artifacts after revoked_artifacts", head + `"runtime_trust":{` + signers + `,"artifact_policy":{"revoked_artifacts":["` + operatorV1Digest + `"],"Revoked_Artifacts":[]}}}`},
		{"revoked_artifacts with a Kelvin sign for k", head + `"runtime_trust":{` + signers + `,"artifact_policy":{"revoked_artifacts":[],"revo\u212aed_artifacts":["` + operatorV1Digest + `"]}}}`},
		{"artifact_policy null after artifact_policy", head + `"runtime_trust":{` + signers + `,"artifact_policy":{"revoked_artifacts":["` + operatorV1Digest + `"]},"artifact_policy":null}}`},
		{"runtime_trust null", head + `"runtime_trust":null}`},
		{"an unknown field inside runtime_trust", head + `"runtime_trust":{` + signers + `,"artifact_policy":{"revoked_artifacts":["` + operatorV1Digest + `"]},"extra":1}}`},
		{"an unknown top-level field", head + `"extra":1,"runtime_trust":` + with + `}`},
		{"a second document after the first", head + `"runtime_trust":` + with + `}{}`},
		{"two revoked digests in reverse order", head + `"runtime_trust":{` + signers + `,"artifact_policy":{"revoked_artifacts":["` + controlPlaneV1Digest + `","` + operatorV1Digest + `"]}}}`},
	} {
		t.Run(row.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "egs.json")
			if err := os.WriteFile(path, []byte(row.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			command, commandErr := loadRevokedArtifacts(path)
			cfg, egsErr := egsconfig.Load(path)
			var served []string
			if egsErr == nil {
				served = cfg.RuntimeTrust.Normalized().ArtifactPolicy.RevokedArtifacts
			}
			t.Logf("command reads %v (error: %v); EGS start: error %v, would serve %v", command, commandErr, egsErr, served)
			if egsErr != nil {
				return // EGS does not start from this file, so it serves nothing from it.
			}
			if commandErr != nil {
				t.Fatalf("EGS starts from a file the command cannot read: %v", commandErr)
			}
			if len(command) != len(served) || (len(command) > 0 && !reflect.DeepEqual(command, served)) {
				t.Fatalf("the command reads %v from a file from which EGS serves %v", command, served)
			}
		})
	}
}

// TestEGSAnswersBeyondThePackagesTable: answers from a stand-in behind
// EGS's TLS settings that the package's own table does not hold, each with
// the exit status ES's reading of the same answer calls for (red-team D of
// PR #122, hypothesis 6).
func TestEGSAnswersBeyondThePackagesTable(t *testing.T) {
	answerWith := func(f *fixture, body func(nonce string) []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body(r.URL.Query().Get(egscontract.NoncedTrustModelNonceParameter)))
		}
	}
	shaped := func(f *fixture, change func(nonce string, answer map[string]any)) func(string) []byte {
		return func(nonce string) []byte {
			body := f.egsAnswer(nonce, nil)
			if change != nil {
				change(nonce, body)
			}
			return mustMarshal(t, body)
		}
	}
	trust := func(a map[string]any) map[string]any { return a["trust_model"].(map[string]any) }
	replaceIn := func(f *fixture, from, to string) func(string) []byte {
		return func(nonce string) []byte {
			body := string(shaped(f, nil)(nonce))
			if !strings.Contains(body, from) && !strings.Contains(from, "%NONCE%") {
				t.Fatalf("control: the answer does not hold %q: %s", from, body)
			}
			return []byte(strings.Replace(body, strings.ReplaceAll(from, "%NONCE%", nonce), strings.ReplaceAll(to, "%NONCE%", nonce), 1))
		}
	}
	for _, row := range []struct {
		name     string
		body     func(f *fixture) func(string) []byte
		wantCode int
	}{
		{"control", func(f *fixture) func(string) []byte { return shaped(f, nil) }, 0},
		{"sequence 2^53", func(f *fixture) func(string) []byte {
			return replaceIn(f, `"sequence":1`, `"sequence":9007199254740992`)
		}, 2},
		{"sequence 2^53-1", func(f *fixture) func(string) []byte {
			return replaceIn(f, `"sequence":1`, `"sequence":9007199254740991`)
		}, 0},
		{"sequence 1.0", func(f *fixture) func(string) []byte { return replaceIn(f, `"sequence":1`, `"sequence":1.0`) }, 2},
		{"sequence 1e0", func(f *fixture) func(string) []byte { return replaceIn(f, `"sequence":1`, `"sequence":1e0`) }, 2},
		{"sequence as a string", func(f *fixture) func(string) []byte { return replaceIn(f, `"sequence":1`, `"sequence":"1"`) }, 2},
		{"sequence -1", func(f *fixture) func(string) []byte { return replaceIn(f, `"sequence":1`, `"sequence":-1`) }, 2},
		{"nonce key in another case only", func(f *fixture) func(string) []byte {
			return replaceIn(f, `"nonce":"%NONCE%"`, `"Nonce":"%NONCE%"`)
		}, 0}, // Go matches it; ES decodes the same way, and ES checks the signature over its own re-encoding
		{"the right nonce, then another under Nonce", func(f *fixture) func(string) []byte {
			return replaceIn(f, `"nonce":"%NONCE%"`, `"nonce":"%NONCE%","Nonce":"`+strings.Repeat("A", 43)+`"`)
		}, 2},
		{"another nonce, then the right one under Nonce", func(f *fixture) func(string) []byte {
			return replaceIn(f, `"nonce":"%NONCE%"`, `"nonce":"`+strings.Repeat("A", 43)+`","Nonce":"%NONCE%"`)
		}, 0},
		{"an empty nonce", func(f *fixture) func(string) []byte {
			return shaped(f, func(_ string, a map[string]any) { trust(a)["nonce"] = "" })
		}, 2},
		{"the nonce padded with =", func(f *fixture) func(string) []byte {
			return shaped(f, func(n string, a map[string]any) { trust(a)["nonce"] = n + "=" })
		}, 2},
		{"the nonce with a trailing space", func(f *fixture) func(string) []byte {
			return shaped(f, func(n string, a map[string]any) { trust(a)["nonce"] = n + " " })
		}, 2},
		{"a served digest with a trailing space", func(f *fixture) func(string) []byte {
			return shaped(f, func(_ string, a map[string]any) {
				trust(a)["runtime_trust"].(map[string]any)["artifact_policy"] = map[string]any{"revoked_artifacts": []string{operatorV1Digest + " ", controlPlaneV1Digest, operatorV2Digest, controlPlaneV2Digest}}
			})
		}, 2},
		{"a served digest twice", func(f *fixture) func(string) []byte {
			return shaped(f, func(_ string, a map[string]any) {
				trust(a)["runtime_trust"].(map[string]any)["artifact_policy"] = map[string]any{"revoked_artifacts": []string{operatorV1Digest, operatorV1Digest, controlPlaneV1Digest, operatorV2Digest, controlPlaneV2Digest}}
			})
		}, 2},
		{"trust_model null", func(f *fixture) func(string) []byte {
			return shaped(f, func(_ string, a map[string]any) { a["trust_model"] = nil })
		}, 2},
		{"an empty body", func(f *fixture) func(string) []byte { return func(string) []byte { return nil } }, 2},
		{"the body null", func(f *fixture) func(string) []byte { return func(string) []byte { return []byte("null") } }, 2},
		{"exactly 262144 bytes", func(f *fixture) func(string) []byte {
			return func(nonce string) []byte {
				body := shaped(f, nil)(nonce)
				return append(body, []byte(strings.Repeat(" ", maxTrustModelBytes-len(body)))...)
			}
		}, 0},
		{"no signature fields at all", func(f *fixture) func(string) []byte {
			return shaped(f, func(_ string, a map[string]any) {
				delete(a, "algorithm")
				delete(a, "key_id")
				delete(a, "signature")
			})
		}, 0}, // documented: the command does not check EGS's signature
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(carriedOverRevocations...)
			f.serveAsEGS(answerWith(f, row.body(f)))
			code, out, errOut := f.run()
			last := strings.TrimSpace(out)
			if i := strings.LastIndex(last, "\n"); i >= 0 {
				last = last[i+1:]
			}
			t.Logf("exit %d; stderr %q; last line %q", code, strings.TrimSpace(errOut), last)
			if code != row.wantCode {
				t.Errorf("exit %d, expected %d", code, row.wantCode)
			}
		})
	}
}

// TestInEffectIsSaidOfTheEGSThatESJSONNames pins a known limit (red-team D
// of PR #122, RT122-2, in the backlog): the command asks the EGS that
// es.json names, and asks systemd about egs.service, and nothing ties the
// two together. Here egs.service's EGS (started before the digests were
// added) does not serve the revocations, while es.json, changed after ES
// started, names a second EGS that does, and the command says "in effect".
// Only root can make es.json differ from what the running ES read. When the
// command learns to tell, this test fails: make it require the refusal.
func TestInEffectIsSaidOfTheEGSThatESJSONNames(t *testing.T) {
	f := newFixture(t)
	f.revoke() // egs.service: started with an empty list; ES started after it
	unitEGS := f.egs.Addr()

	// The digests are added to egs.json; egs.service is not restarted.
	f.writeRevoked(carriedOverRevocations...)
	code, out, _ := f.run()
	if code != 1 || !strings.Contains(out, "not served: ") {
		t.Fatalf("control: with es.json naming the unit's EGS the command must say not served; exit %d:\n%s", code, out)
	}

	// A second EGS, not the unit's, started from the file as it is now.
	cfg, err := egsconfig.Load(f.egsPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := egsapp.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := second.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Shutdown(context.Background()) })
	// es.json now names the second EGS. The stand-in systemctl still reports
	// both units as they were: neither restarted.
	f.setEGSURL("https://" + addr)

	code, out, errOut := f.run()
	if code != 0 || !strings.Contains(out, "and in effect") {
		t.Fatalf("the unit's EGS %s serves no revocation, es.json names %s: exit %d, want today's 0 and \"in effect\"; if the command now tells, require that here\n%s%s", unitEGS, addr, code, out, errOut)
	}
}
