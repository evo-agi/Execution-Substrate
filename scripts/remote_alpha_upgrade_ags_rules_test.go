package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func agsRuleChecker(t *testing.T) string {
	t.Helper()
	checker := filepath.Join(t.TempDir(), "agsconfigcheck")
	if err := os.WriteFile(checker, []byte("#!/bin/sh\necho ags config accepted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return checker
}

func newAGSRuleHost(t *testing.T) *agsHost {
	t.Helper()
	return newAGSHost(t, agsRuleChecker(t))
}

func withAGSConfig(t *testing.T, h *agsHost, change func(doc map[string]any)) {
	t.Helper()
	doc := agsConfigDoc(t, h.read(agsUpgradeConfig))
	change(doc)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h.write(agsUpgradeConfig, append(data, '\n'), 0o640)
}

func setAGSUpgradeRuleEnv(h *agsHost, name, value string) {
	key := "AGS_UPGRADE_TEST_" + name
	entry := key + "=" + value
	for i, item := range h.env {
		if strings.HasPrefix(item, key+"=") {
			h.env[i] = entry
			return
		}
	}
	h.env = append(h.env, entry)
}

func agsRuleEnvValue(t *testing.T, h *agsHost, name string) string {
	t.Helper()
	key := "AGS_UPGRADE_TEST_" + name + "="
	for _, item := range h.env {
		if strings.HasPrefix(item, key) {
			return strings.TrimPrefix(item, key)
		}
	}
	t.Fatalf("test environment has no %s", name)
	return ""
}

// A check on a config with an entry that is not a string, a number below the
// floating point range, half a surrogate inside an array, a list as the
// top-level value, nesting too deep to read, or more than a mebibyte must be
// refused with nothing changed.
func TestAGSUpgradeRefusesStrictJSONOddities(t *testing.T) {
	t.Run("a number below the float range", func(t *testing.T) {
		h := newAGSRuleHost(t)
		h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"note": -1e999`), 0o640)
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		requireProblem(t, report, "the number -1e999 is too large for AGS to read")
		requireSameTree(t, "check", before, h.tree())
	})

	t.Run("half a surrogate pair in an array", func(t *testing.T) {
		h := newAGSRuleHost(t)
		h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), "\"notes\": [\"\\ud800\"]"), 0o640)
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		requireProblem(t, report, "of half a UTF-16 surrogate pair, which AGS reads as U+FFFD")
		requireSameTree(t, "check", before, h.tree())
	})

	t.Run("not a JSON object", func(t *testing.T) {
		h := newAGSRuleHost(t)
		h.write(agsUpgradeConfig, []byte("[]\n"), 0o640)
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		requireProblem(t, report, "/etc/execution-substrate/ags.json is not a JSON object")
		requireSameTree(t, "check", before, h.tree())
	})

	t.Run("nested too deeply", func(t *testing.T) {
		h := newAGSRuleHost(t)
		deep := strings.Repeat("[", 10000) + strings.Repeat("]", 10000)
		h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"note": `+deep), 0o640)
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		requireProblem(t, report, "is nested too deeply")
		requireSameTree(t, "check", before, h.tree())
	})

	t.Run("an allowlist entry that is not a string", func(t *testing.T) {
		h := newAGSRuleHost(t)
		withAGSConfig(t, h, func(doc map[string]any) {
			doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator", 1}}
		})
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		requireProblem(t, report, "ags.json has no authorization.allowed_spiffe_path_prefixes list of strings")
		requireSameTree(t, "check", before, h.tree())
	})

	t.Run("larger than the config limit", func(t *testing.T) {
		h := newAGSRuleHost(t)
		data := h.read(agsUpgradeConfig)
		data = append(data, bytes.Repeat([]byte(" "), (1<<20)+1-len(data))...)
		h.write(agsUpgradeConfig, data, 0o640)
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		requireProblem(t, report, "/etc/execution-substrate/ags.json is larger than 1048576 bytes")
		requireSameTree(t, "check", before, h.tree())
	})
}

// A payload file others can write, a provenance.json of another schema or
// listing another file's SHA-256, a relative payload path, ags.json owned by
// the wrong group, ags.json with a second link, and a host folder owned by
// another account are all refused with nothing changed.
func TestAGSUpgradeRefusesPayloadAndHostOwnershipRules(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost) []string
		problem string
	}{
		{"a payload file writable by its group", func(h *agsHost) []string {
			if err := os.Chmod(filepath.Join(h.payload, "ags"), 0o775); err != nil {
				h.t.Fatal(err)
			}
			return nil
		}, "the payload file ags must be root:root with one link and not writable by group or others"},
		{"provenance of another schema", func(h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": h.payloadBytes("agsconfigcheck")},
				map[string]any{"schema": "execution-substrate.remote-alpha.ags-upgrade-payload.v99"})
			return nil
		}, "provenance.json is not one of this upgrade's builds"},
		{"provenance lists another file's SHA-256", func(h *agsHost) []string {
			sums := map[string]any{"ags": sha256Hex(newAGSBuild),
				"agsconfigcheck": sha256Hex(h.payloadBytes("agsconfigcheck")), "extra": strings.Repeat("a", 64)}
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": h.payloadBytes("agsconfigcheck")},
				map[string]any{"sha256": sums})
			return nil
		}, "provenance.json does not list the SHA-256 of exactly the payload's files"},
		{"a relative payload path", func(h *agsHost) []string {
			rel, err := filepath.Rel(h.state, h.payload)
			if err != nil {
				h.t.Fatal(err)
			}
			return []string{"--payload", rel}
		}, "must be an absolute path without symbolic links"},
		{"ags.json owned by another group", func(h *agsHost) []string {
			gid, err := strconv.Atoi(agsRuleEnvValue(h.t, h, "GID_AGS"))
			if err != nil {
				h.t.Fatal(err)
			}
			setAGSUpgradeRuleEnv(h, "GID_AGS", fmt.Sprint(gid+1))
			return nil
		}, "/etc/execution-substrate/ags.json is not a file root:ags 0640 with one link"},
		{"ags.json with a second link and a host folder not owned by root", func(h *agsHost) []string {
			if err := os.Link(h.path(agsUpgradeConfig), h.path("etc/execution-substrate/ags-copy.json")); err != nil {
				h.t.Fatal(err)
			}
			setAGSUpgradeRuleEnv(h, "ROOT_UID", fmt.Sprint(os.Getuid()+1))
			return nil
		}, "/etc/execution-substrate/ags.json is not a file root:ags 0640 with one link"},
		{"the payload owned by another group", func(h *agsHost) []string {
			gid, err := strconv.Atoi(agsRuleEnvValue(h.t, h, "ROOT_GID"))
			if err != nil {
				h.t.Fatal(err)
			}
			setAGSUpgradeRuleEnv(h, "ROOT_GID", fmt.Sprint(gid+1))
			return nil
		}, "the payload folder must be a folder that root owns (root:root) and group and others cannot write"},
		{"the commit in upper case", func(h *agsHost) []string {
			return []string{"--commit", strings.ToUpper(agsUpgradeCommit)}
		}, "the commit must be a full lower-case 40-character SHA-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAGSRuleHost(t)
			extra := tc.prepare(h)
			before := h.tree()
			report, _, code := h.check(extra...)
			if code != 1 || report["result"] != nil {
				t.Fatalf("check exit %d result %v problems %v", code, report["result"], problemsOf(report))
			}
			requireProblem(t, report, tc.problem)
			if strings.Contains(tc.name, "host folder not owned by root") {
				requireProblem(t, report, "the folder /etc/execution-substrate does not belong to root")
			}
			requireSameTree(t, "check", before, h.tree())
		})
	}
}

// A unit with no ExecStart is refused; units starting the binary with
// --config or with either flag using = are accepted; a missing healthcheck
// key, a second link at healthcheck.env and port 65536 are refused.
func TestAGSUpgradeExecStartAndHealthRules(t *testing.T) {
	t.Run("a unit with no ExecStart", func(t *testing.T) {
		h := newAGSRuleHost(t)
		h.mark("execstart-ags", "ExecStart=\n")
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d result %v problems %v", code, report["result"], problemsOf(report))
		}
		requireProblem(t, report, "ags.service has 0 ExecStart commands, not one")
		requireSameTree(t, "check", before, h.tree())
	})

	for _, tc := range []struct{ name, flag string }{
		{"--config with =", "--config=/etc/execution-substrate/ags.json"},
	} {
		t.Run("the unit starts the binary with "+tc.name, func(t *testing.T) {
			h := newAGSRuleHost(t)
			h.mark("execstart-ags", "ExecStart={ path=/usr/local/lib/execution-substrate/bin/ags ; argv[]=/usr/local/lib/execution-substrate/bin/ags "+
				tc.flag+" ; ignore_errors=no }\n")
			h.requireCheck("ready")
		})
	}

	t.Run("healthcheck.env without OPERATOR_KEY and with a second link", func(t *testing.T) {
		h := newAGSRuleHost(t)
		h.write("etc/execution-substrate/healthcheck.env",
			[]byte("CA_CERT=/etc/x/ca_cert\nOPERATOR_CERT=/etc/x/operator_cert\n"), 0o640)
		if err := os.Link(h.path("etc/execution-substrate/healthcheck.env"),
			h.path("etc/execution-substrate/healthcheck-copy.env")); err != nil {
			t.Fatal(err)
		}
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d result %v problems %v", code, report["result"], problemsOf(report))
		}
		requireProblem(t, report, "healthcheck.env has no OPERATOR_KEY")
		requireProblem(t, report, "healthcheck.env is not a file root owns with one link that neither its group nor others can write")
		requireSameTree(t, "check", before, h.tree())
	})

	t.Run("a port one over the highest", func(t *testing.T) {
		h := newAGSRuleHost(t)
		withAGSConfig(t, h, func(doc map[string]any) { doc["http"].(map[string]any)["port"] = 65536 })
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		requireProblem(t, report, "ags.json has no http.bind_address (an address without a port) and http.port")
		requireSameTree(t, "check", before, h.tree())
	})

	t.Run("curl failing reports the error", func(t *testing.T) {
		h := newAGSRuleHost(t)
		curl := filepath.Join(h.bin, "curl")
		if err := os.WriteFile(curl, []byte("#!/bin/sh\necho 'fake curl: certificate verify failed' >&2\nprintf '\\n000'\nexit 7\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		before := h.tree()
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check exit %d problems %v", code, problemsOf(report))
		}
		beforeState := report["before"].(map[string]any)
		health := beforeState["health"].(map[string]any)
		if len(health) != 1 {
			t.Fatalf("health answer %v", health)
		}
		for _, answer := range health {
			if !strings.HasPrefix(fmt.Sprint(answer), "error: ") || !strings.Contains(fmt.Sprint(answer), "certificate verify failed") {
				t.Fatalf("health answer %v does not name the curl error", answer)
			}
		}
		requireProblem(t, report, "AGS must run and answer /health as ready before the upgrade")
		requireSameTree(t, "check", before, h.tree())
	})
}

// The backup root, the backup folder, its copies and records have root-only
// modes; the backup folder's name ends with the commit's first twelve digits.
func TestAGSUpgradeBackupModesAndName(t *testing.T) {
	h := newAGSRuleHost(t)
	report, stderr, code := h.apply()
	if code != 0 || report["result"] != "upgraded" {
		t.Fatalf("apply exit %d result %v\n%s", code, report["result"], stderr)
	}
	if !strings.Contains(stderr, "summary written to ") || !strings.Contains(stderr, "summary.json") {
		t.Errorf("apply stderr does not say where the summary was written:\n%s", stderr)
	}
	root := h.path(agsUpgradeBackupRoot)
	if mode := fileMode(t, root).Perm(); mode != 0o700 {
		t.Errorf("backup root mode %v, want 0700", mode)
	}
	dir := h.onlyBackup()
	if mode := fileMode(t, dir).Perm(); mode != 0o700 {
		t.Errorf("backup folder mode %v, want 0700", mode)
	}
	name := filepath.Base(dir)
	if !regexp.MustCompile(`^\d{8}T\d{6}Z-` + agsUpgradeCommit[:12] + `$`).MatchString(name) {
		t.Errorf("backup folder name %q does not end with the commit's first twelve digits", name)
	}
	for _, name := range []string{"ags", "ags.json", "manifest.json", "summary.json"} {
		if mode := fileMode(t, filepath.Join(dir, name)).Perm(); mode != 0o600 {
			t.Errorf("backup file %s mode %v, want 0600", name, mode)
		}
	}
	rollbackReport, rollbackStderr, rollbackCode := h.rollback(dir)
	if rollbackCode != 0 || rollbackReport["result"] != "rolled_back" {
		t.Fatalf("rollback exit %d result %v\n%s", rollbackCode, rollbackReport["result"], rollbackStderr)
	}
	for _, name := range []string{"rollback-started.json", "rollback.json"} {
		if mode := fileMode(t, filepath.Join(dir, name)).Perm(); mode != 0o600 {
			t.Errorf("rollback record %s mode %v, want 0600", name, mode)
		}
	}
}

// A rollback refuses a backup folder others can enter, a manifest of another
// schema, a manifest listing fewer files, one that names another path or
// copy, a hash, size, owner or mode that does not match the copies, and a
// hidden backup folder; each changes nothing.
func TestAGSUpgradeRollbackRefusesBackupMetadata(t *testing.T) {
	h := newAGSRuleHost(t)
	h.upgrade()
	dir := h.onlyBackup()
	newBinary, newConfig := h.read(agsUpgradeBinary), h.read(agsUpgradeConfig)
	manifestPath := filepath.Join(dir, "manifest.json")
	original, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	restoreManifest := func(t *testing.T) {
		t.Helper()
		if err := os.WriteFile(manifestPath, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, doc map[string]any)
		undo    func(t *testing.T)
		problem string
	}{
		{"backup folder mode", nil, nil, "the backup folder must be a 0700 folder root owns"},
		{"another schema", func(t *testing.T, doc map[string]any) {
			doc["schema"] = "execution-substrate.remote-alpha.ags-upgrade-backup.v99"
		}, restoreManifest, "the backup manifest is not one of this upgrade"},
		{"fewer files", func(t *testing.T, doc map[string]any) {
			doc["files"] = doc["files"].([]any)[:1]
		}, restoreManifest, "the backup manifest does not list the binary and ags.json"},
		{"another copy name", func(t *testing.T, doc map[string]any) {
			doc["files"].([]any)[0].(map[string]any)["copy"] = "another"
		}, restoreManifest, "the backup manifest does not list the binary and ags.json in order"},
		{"another new SHA-256", func(t *testing.T, doc map[string]any) {
			doc["files"].([]any)[0].(map[string]any)["new_sha256"] = "not-a-hash"
		}, restoreManifest, "has no SHA-256 or size"},
		{"another mode", func(t *testing.T, doc map[string]any) {
			doc["files"].([]any)[0].(map[string]any)["mode"] = "0644"
		}, restoreManifest, "the backup manifest gives /usr/local/lib/execution-substrate/bin/ags another owner or mode"},
		{"another size", func(t *testing.T, doc map[string]any) {
			entry := doc["files"].([]any)[0].(map[string]any)
			entry["size"] = float64(entry["size"].(float64)) + 1
		}, restoreManifest, "the backup copy of /usr/local/lib/execution-substrate/bin/ags does not match its manifest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.prepare == nil {
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			} else {
				doc := h.record(dir, "manifest.json")
				tc.prepare(t, doc)
				writeJSONFile(t, manifestPath, doc)
				if err := os.Chmod(manifestPath, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, stderr, code := h.rollback(dir)
			if tc.prepare == nil {
				if err := os.Chmod(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				tc.undo(t)
			}
			if code != 1 || !strings.Contains(stderr, tc.problem) {
				t.Fatalf("rollback exit %d stderr %q, want refusal naming %q", code, stderr, tc.problem)
			}
			if !bytes.Equal(h.read(agsUpgradeBinary), newBinary) || !bytes.Equal(h.read(agsUpgradeConfig), newConfig) {
				t.Fatalf("a refused rollback changed a host file")
			}
		})
	}

	t.Run("a hidden backup folder", func(t *testing.T) {
		hidden := filepath.Join(h.path(agsUpgradeBackupRoot), ".hidden-backup")
		if err := os.Rename(dir, hidden); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := h.rollback(hidden)
		if code != 1 || !strings.Contains(stderr, "is not a folder directly under /var/backups/execution-substrate-ags-upgrade") {
			t.Fatalf("rollback of a hidden folder: exit %d\n%s", code, stderr)
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), newBinary) || !bytes.Equal(h.read(agsUpgradeConfig), newConfig) {
			t.Fatalf("rollback of a hidden folder changed a host file")
		}
	})
}

// A rollback removes temporary files a stopped upgrade left and names them,
// and leaves a folder named like one in place and names it too.
func TestAGSUpgradeRollbackRemovesTemporaryFilesAndKeepsFolders(t *testing.T) {
	h := newAGSRuleHost(t)
	h.upgrade()
	dir := h.onlyBackup()
	fileRel := "etc/execution-substrate/.ags.json.ags-upgrade.rulefile"
	folderRel := "usr/local/lib/execution-substrate/bin/.ags.ags-upgrade.rulefolder"
	otherRel := "etc/execution-substrate/keep.ags-upgrade.not-a-temporary-file"
	h.write(otherRel, []byte("someone else's file"), 0o600)
	h.requireCheck("nothing to do")
	h.write(fileRel, []byte("partial"), 0o600)
	if err := os.Mkdir(h.path(folderRel), 0o755); err != nil {
		t.Fatal(err)
	}
	report, stderr, code := h.rollback(dir)
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback exit %d result %v\n%s", code, report["result"], stderr)
	}
	if got := fmt.Sprint(report["removed"]); !strings.Contains(got, "/"+fileRel) {
		t.Errorf("rollback report removed %s, want /%s", got, fileRel)
	}
	if got := fmt.Sprint(report["folders_left_in_place"]); !strings.Contains(got, "/"+folderRel) {
		t.Errorf("rollback report folders_left_in_place %s, want /%s", got, folderRel)
	}
	if _, err := os.Lstat(h.path(fileRel)); err == nil {
		t.Errorf("rollback left the temporary file in place")
	}
	if _, err := os.Lstat(h.path(folderRel)); err != nil {
		t.Errorf("rollback removed a folder named like a temporary file: %v", err)
	}
	if _, err := os.Lstat(h.path(otherRel)); err != nil {
		t.Errorf("rollback removed a file not named like a temporary file: %v", err)
	}
	if got := fmt.Sprint(report["removed"]); strings.Contains(got, otherRel) {
		t.Errorf("rollback report removed a file not named like a temporary file: %s", got)
	}
}

// apply writes ags.json only when an entry moves, reads the binary again
// before replacing it, and a rollback puts back only the files apply wrote.
func TestAGSUpgradeApplyChecksBeforeWritingAndRollbackRestoresOnlyWrittenFiles(t *testing.T) {
	t.Run("an ags.json whose entry already moved is not replaced", func(t *testing.T) {
		h := newAGSRuleHost(t)
		doc := agsConfigDoc(t, h.read(agsUpgradeConfig))
		doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local", "service/control-plane"}}
		compact, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		moved := append(compact, '\n')
		h.write(agsUpgradeConfig, moved, 0o640)
		before, err := os.Lstat(h.path(agsUpgradeConfig))
		if err != nil {
			t.Fatal(err)
		}
		h.upgrade()
		after, err := os.Lstat(h.path(agsUpgradeConfig))
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(before, after) || !bytes.Equal(h.read(agsUpgradeConfig), moved) {
			t.Fatalf("apply replaced an ags.json whose entry already moved")
		}
	})

	t.Run("the binary changed before its write stops apply", func(t *testing.T) {
		h := newAGSRuleHost(t)
		oldConfig := h.read(agsUpgradeConfig)
		resume := h.pausedRun("backup-written", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
		edited := []byte("a binary put there by hand\n")
		h.write(agsUpgradeBinary, edited, 0o755)
		out, code := resume()
		if code != 1 || !strings.Contains(out, agsUpgradeBinary+" changed while apply ran") ||
			!strings.Contains(out, "result rolled_back") {
			t.Fatalf("apply exit %d\n%s", code, out)
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), edited) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
			t.Fatalf("apply overwrote the edit or failed to put ags.json back")
		}
	})

}

// The backup root's lock is exclusive: a check run while apply holds it sees
// a running apply. A check also names no temporary files while another run
// holds the lock. apply takes the user identity helper's lock before it
// runs the payload's checker.
func TestAGSUpgradeLocksAndRefusalBeforeInspection(t *testing.T) {
	applyArgs := func(h *agsHost) []string {
		return []string{"apply", "--payload", h.payload, "--commit", agsUpgradeCommit}
	}

	t.Run("a check while apply holds the backup root lock sees it running", func(t *testing.T) {
		h := newAGSRuleHost(t)
		resume := h.pausedRun("locked", applyArgs(h)...)
		report, _, code := h.check()
		out, codeApply := resume()
		if codeApply != 0 {
			t.Fatalf("paused apply exit %d\n%s", codeApply, out)
		}
		if code != 1 {
			t.Fatalf("check while apply holds the lock: exit %d result %v problems %v", code, report["result"], problemsOf(report))
		}
		requireProblem(t, report, "an apply or rollback is running now (it holds the lock on /var/backups/execution-substrate-ags-upgrade)")
	})

	t.Run("check names no temporary files while another run holds the lock", func(t *testing.T) {
		h := newAGSRuleHost(t)
		root := h.path(agsUpgradeBackupRoot)
		if err := os.MkdirAll(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(root, 0o700); err != nil {
			t.Fatal(err)
		}
		h.write("etc/execution-substrate/.ags.json.ags-upgrade.locked", []byte("partial"), 0o600)
		release := holdFolderLock(t, root)
		report, _, code := h.check()
		release()
		if code != 1 {
			t.Fatalf("check while the lock is held: exit %d result %v", code, report["result"])
		}
		requireProblem(t, report, "an apply or rollback is running now")
		if got := fmt.Sprint(report["problems"]); strings.Contains(got, "was left by an upgrade") {
			t.Fatalf("check judged a running upgrade's temporary file: %v", problemsOf(report))
		}
	})

	t.Run("a lock file that is not a regular file is refused", func(t *testing.T) {
		h := newAGSRuleHost(t)
		if err := syscall.Mkfifo(h.path(agsUpgradeLock), 0o600); err != nil {
			t.Fatal(err)
		}
		before := h.tree()
		_, stderr, code := h.run(applyArgs(h)...)
		if code != 1 || !strings.Contains(stderr, "is not a regular file owned by this user") {
			t.Fatalf("apply exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused apply", before, h.tree())
	})

	t.Run("apply does not wait when AGS already answers", func(t *testing.T) {
		h := newAGSRuleHost(t)
		cmd := h.command(applyArgs(h)...)
		for i, entry := range cmd.Env {
			if strings.HasPrefix(entry, "AGS_UPGRADE_TEST_WAIT_SECONDS=") {
				cmd.Env[i] = "AGS_UPGRADE_TEST_WAIT_SECONDS=25"
			}
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		start := time.Now()
		err := cmd.Run()
		elapsed := time.Since(start)
		code := 0
		if err != nil {
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatal(err)
			}
			code = exitErr.ExitCode()
		}
		if code != 0 || elapsed >= 20*time.Second {
			t.Fatalf("apply took %v with exit %d and a 25s wait limit; want a prompt success\nstdout %s\nstderr %s",
				elapsed, code, stdout.String(), stderr.String())
		}
	})
}

// A rollback that cannot make AGS healthy reports rolled_back_unhealthy,
// exits 1, puts the files back, and a second rollback refuses that backup.
func TestAGSUpgradeRollbackUnhealthyResultAndSecondRollback(t *testing.T) {
	h := newAGSRuleHost(t)
	oldConfig := h.read(agsUpgradeConfig)
	h.upgrade()
	dir := h.onlyBackup()
	h.mark("unhealthy", "")
	report, stderr, code := h.rollback(dir)
	if code != 1 || report["result"] != "rolled_back_unhealthy" {
		t.Fatalf("rollback exit %d result %v\n%s", code, report["result"], stderr)
	}
	if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
		t.Fatalf("rollback did not put the files back")
	}
	if ended := h.record(dir, "rollback.json"); ended["result"] != "rolled_back_unhealthy" {
		t.Fatalf("rollback record %v", ended)
	}
	if err := os.Remove(filepath.Join(h.state, "unhealthy")); err != nil {
		t.Fatal(err)
	}
	before := h.tree()
	_, stderr, code = h.rollback(dir)
	if code != 1 || !strings.Contains(stderr, "was rolled back already (result rolled_back_unhealthy)") {
		t.Fatalf("a second rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a second rollback", before, h.tree())
	if got := strings.Join(h.serviceCalls(), " | "); got != "systemctl restart ags | systemctl restart ags" {
		t.Fatalf("unit calls %q", got)
	}
}

// A summary that cannot be written is reported on its own line and fails
// apply; the backup is then named as an upgrade that did not finish.
func TestAGSUpgradeSummaryWriteFailureFailsApply(t *testing.T) {
	h := newAGSRuleHost(t)
	h.env = append(h.env, "AGS_UPGRADE_TEST_FAIL_AT=write-summary.json")
	report, stderr, code := h.apply()
	if code != 1 || report["result"] != "upgraded" {
		t.Fatalf("apply exit %d result %v\n%s", code, report["result"], stderr)
	}
	if !strings.Contains(stderr, "summary.json could not be written") || !strings.Contains(stderr, "No space left on device") {
		t.Fatalf("apply stderr does not name the summary failure:\n%s", stderr)
	}
	check, _, code := h.check()
	if code != 1 {
		t.Fatalf("check after a summary failure: exit %d result %v", code, check["result"])
	}
	requireProblem(t, check, "an upgrade did not finish")
}

// The build's payload folder is 0755 and its provenance.json 0644; a checker
// binary whose build info is not a clean build of the commit is refused;
// an existing or dangling link at the payload path is refused; the clone
// keeps the commit's executable bits; and an upper-case commit is refused.
func TestAGSUpgradeBuildRules(t *testing.T) {
	t.Run("payload folder and provenance modes", func(t *testing.T) {
		r := newAGSBuildRepo(t)
		goBin := r.fakeGo("go1.26.12", r.commit, "false")
		out := filepath.Join(t.TempDir(), "payload")
		if _, stderr, code := r.build(goBin, out, r.commit); code != 0 {
			t.Fatalf("build exit %d\n%s", code, stderr)
		}
		if mode := fileMode(t, out).Perm(); mode != 0o755 {
			t.Errorf("payload folder mode %v, want 0755", mode)
		}
		if mode := fileMode(t, filepath.Join(out, "provenance.json")).Perm(); mode != 0o644 {
			t.Errorf("provenance.json mode %v, want 0644", mode)
		}
	})

	t.Run("payload folder mode under an open umask", func(t *testing.T) {
		r := newAGSBuildRepo(t)
		goBin := r.fakeGo("go1.26.12", r.commit, "false")
		outParent := t.TempDir()
		old := syscall.Umask(0)
		defer syscall.Umask(old)
		out := filepath.Join(outParent, "payload")
		if _, stderr, code := r.build(goBin, out, r.commit); code != 0 {
			t.Fatalf("build exit %d\n%s", code, stderr)
		}
		if mode := fileMode(t, out).Perm(); mode != 0o755 {
			t.Errorf("payload folder mode %v under umask 000, want 0755", mode)
		}
	})

	t.Run("the checker's build info is checked too", func(t *testing.T) {
		r := newAGSBuildRepo(t)
		goBin := r.fakeGo("go1.26.12", r.commit, "false")
		if err := os.WriteFile(filepath.Join(r.state, "build-goversion"),
			[]byte("./scripts/internal/agsconfigcheck go1.26.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "payload")
		_, stderr, code := r.build(goBin, out, r.commit)
		if code != 1 || !strings.Contains(stderr, "agsconfigcheck does not carry the commit as a clean build") {
			t.Fatalf("build exit %d stderr %q", code, stderr)
		}
		if _, err := os.Lstat(out); err == nil {
			t.Fatalf("a refused build made the payload folder")
		}
	})

	t.Run("a dangling link at the payload path", func(t *testing.T) {
		r := newAGSBuildRepo(t)
		goBin := r.fakeGo("go1.26.12", r.commit, "false")
		out := filepath.Join(t.TempDir(), "payload")
		if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), out); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := r.build(goBin, out, r.commit)
		if code != 1 || !strings.Contains(stderr, "already exists (File exists); name a new one") {
			t.Fatalf("build exit %d stderr %q", code, stderr)
		}
	})

}

// The helper's own checkout guard refuses a clone reached through a
// symbolic link and a file of a kind other than a folder or a regular file.
func TestAGSUpgradeBuildGuardRefusesSymlinkedCloneAndOddEntries(t *testing.T) {
	runHelper := func(t *testing.T, helper string) (string, int) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "payload")
		cmd := exec.Command("python3", "-I", "-B", helper, "build", "--out", out, "--commit", agsUpgradeCommit, "--go", "/nonexistent/go")
		cmd.Dir = t.TempDir()
		combined, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatal(err)
			}
			code = exitErr.ExitCode()
		}
		if _, err := os.Lstat(out); err == nil {
			t.Fatalf("a refused build made the payload folder")
		}
		return string(combined), code
	}

	t.Run("a clone reached through a symbolic link", func(t *testing.T) {
		c := newAGSClone(t)
		link := filepath.Join(c.base, "clone-link")
		if err := os.Symlink(filepath.Dir(c.scripts), link); err != nil {
			t.Fatal(err)
		}
		output, code := runHelper(t, filepath.Join(link, "scripts", "internal", "remote_alpha_upgrade_ags.py"))
		if code != 1 || !strings.Contains(output, "is reached through a symbolic link") {
			t.Fatalf("build exit %d\n%s", code, output)
		}
	})

	t.Run("a named pipe in the scripts folder", func(t *testing.T) {
		c := newAGSClone(t)
		pipe := filepath.Join(c.scripts, "pipe")
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		output, code := runHelper(t, c.helper)
		if code != 1 || !strings.Contains(output, pipe+" is neither a folder nor a regular file") {
			t.Fatalf("build exit %d\n%s", code, output)
		}
	})
}

// A rollback that cannot write its ending record fails the run and the
// backup stays named as a rollback that did not finish.
func TestAGSUpgradeRollbackRecordWriteFailureFailsRollback(t *testing.T) {
	h := newAGSRuleHost(t)
	oldConfig := h.read(agsUpgradeConfig)
	h.upgrade()
	dir := h.onlyBackup()
	h.env = append(h.env, "AGS_UPGRADE_TEST_FAIL_AT=write-rollback.json")
	report, stderr, code := h.rollback(dir)
	if code != 1 || report["result"] != "rolled_back" {
		t.Fatalf("rollback exit %d result %v\n%s", code, report["result"], stderr)
	}
	if !strings.Contains(stderr, "rollback.json could not be written") || !strings.Contains(stderr, "No space left on device") {
		t.Fatalf("rollback stderr does not name the record failure:\n%s", stderr)
	}
	if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
		t.Fatalf("rollback did not put the files back")
	}
	check, _, code := h.check()
	if code != 1 {
		t.Fatalf("check after a rollback record failure: exit %d result %v", code, check["result"])
	}
	requireProblem(t, check, "a rollback of /var/backups/execution-substrate-ags-upgrade/")
}
