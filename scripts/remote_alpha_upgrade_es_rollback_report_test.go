package scripts_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const goodRollbackStdout = `es and nomad stopped for the restore
files restored from <ROOT>/var/backups/execution-substrate-es-upgrade/<BACKUP>; removed ['/etc/nomad.d/tls']
nomad and es started
nomad has a named leader at http://127.0.0.1:4646
{
  "after": {
    "health": {
      "https://127.0.0.1:8444/health": "ready",
      "https://127.0.0.1:8445/health": "ready",
      "https://127.0.0.1:8445/v1/executions:contract": "200"
    },
    "services": {
      "ags": "active",
      "ars": "active",
      "docker": "active",
      "egs": "active",
      "es": "active",
      "nomad": "active",
      "spire-agent": "active",
      "spire-server": "active",
      "vault": "active"
    }
  },
  "restored": {
    "absent_at_backup": [],
    "removed": [
      "/etc/nomad.d/tls"
    ],
    "restored": [
      {
        "changed": true,
        "path": "<ROOT>/etc/execution-substrate/es.json"
      },
      {
        "changed": true,
        "path": "<ROOT>/usr/local/lib/execution-substrate/bin/es"
      },
      {
        "changed": true,
        "path": "<ROOT>/usr/local/bin/es-runtime-support"
      },
      {
        "changed": true,
        "path": "<ROOT>/etc/nomad.d/nomad.hcl"
      }
    ]
  }
}
`

func normalizeUpgradeOutput(h *upgradeHost, text string) string {
	text = strings.ReplaceAll(text, h.root, "<ROOT>")
	text = strings.ReplaceAll(text, h.state, "<STATE>")
	backup := regexp.MustCompile(`\d{8}T\d{6}Z-[0-9a-f]{12}`)
	text = backup.ReplaceAllString(text, "<BACKUP>")
	timestamps := regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`)
	text = timestamps.ReplaceAllString(text, "<TIME>")
	pin := regexp.MustCompile(`server key SHA-256 [0-9a-f]{64}`)
	return pin.ReplaceAllString(text, "server key SHA-256 <PIN>")
}

func stringList(t *testing.T, value any) []string {
	t.Helper()
	raw, ok := value.([]any)
	if !ok {
		t.Fatalf("value %v is not a list", value)
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("list entry %v is not a string", item)
		}
		out = append(out, text)
	}
	return out
}

func boolList(t *testing.T, value any) []bool {
	t.Helper()
	raw, ok := value.([]any)
	if !ok {
		t.Fatalf("value %v is not a list", value)
	}
	out := make([]bool, 0, len(raw))
	for _, item := range raw {
		flag, ok := item.(bool)
		if !ok {
			t.Fatalf("list entry %v is not a bool", item)
		}
		out = append(out, flag)
	}
	return out
}

func objectList(t *testing.T, value any) []map[string]any {
	t.Helper()
	raw, ok := value.([]any)
	if !ok {
		t.Fatalf("value %v is not a list", value)
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("list entry %v is not an object", item)
		}
		out = append(out, entry)
	}
	return out
}

func objectValue(t *testing.T, value any, label string) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("%s is %v, not an object", label, value)
	}
	return object
}

func parseJSONOutput(t *testing.T, label, text string) map[string]any {
	t.Helper()
	var report map[string]any
	if err := json.Unmarshal([]byte(text), &report); err != nil {
		t.Fatalf("%s is not JSON: %v\n%s", label, err, text)
	}
	return report
}

func rollbackJSON(t *testing.T, stdout string) map[string]any {
	t.Helper()
	at := strings.Index(stdout, "\n{\n")
	if at < 0 && strings.HasPrefix(stdout, "{\n") {
		return parseJSONOutput(t, "rollback output", stdout)
	}
	if at < 0 {
		t.Fatalf("rollback printed no JSON report:\n%s", stdout)
	}
	return parseJSONOutput(t, "rollback output", stdout[at+1:])
}

func printedReport(t *testing.T, label, stdout string) map[string]any {
	t.Helper()
	at := strings.LastIndex(stdout, "\n{\n")
	if at < 0 && strings.HasPrefix(stdout, "{\n") {
		return parseJSONOutput(t, label, stdout)
	}
	if at < 0 {
		t.Fatalf("%s printed no JSON report:\n%s", label, stdout)
	}
	return parseJSONOutput(t, label, stdout[at+1:])
}

func replaceWithNonEmptyDir(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "keep"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wrapACLSetupCheck(t *testing.T, h *upgradeHost, actions string) {
	t.Helper()
	original := filepath.Join(h.bin, "acl-setup-original")
	if err := os.Rename(filepath.Join(h.bin, "acl-setup"), original); err != nil {
		t.Fatal(err)
	}
	body := "#!/usr/bin/env bash\nset -u\n" +
		"if [[ \"${1:-}\" == \"check\" ]]; then\n" + actions + "\nfi\n" +
		"exec \"$(dirname \"$0\")/acl-setup-original\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(h.bin, "acl-setup"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// wrapSystemctlForStateRead replaces the fake systemctl with one that fails
// to give an answer when the multi-unit state read is asked for while the
// marker services-state-unreadable is present.
func wrapSystemctlForStateRead(t *testing.T, h *upgradeHost) {
	t.Helper()
	original := filepath.Join(h.bin, "systemctl-original")
	if err := os.Rename(filepath.Join(h.bin, "systemctl"), original); err != nil {
		t.Fatal(err)
	}
	body := `#!/usr/bin/env bash
set -u
s="$FAKE_STATE"
if [[ -e "$s/services-state-unreadable" && "$1" == "is-active" && $# -gt 2 ]]
then
  echo "systemctl $*" >> "$s/calls.log"
  printf '\377\n'
  exit 0
fi
exec "$(dirname "$0")/systemctl-original" "$@"
`
	if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// wrapCurlForSecondHealthRead replaces the fake curl with one that removes
// healthcheck.env after the first complete health read, so the second read
// cannot start.
func wrapCurlForSecondHealthRead(t *testing.T, h *upgradeHost) {
	t.Helper()
	original := filepath.Join(h.bin, "curl-original")
	if err := os.Rename(filepath.Join(h.bin, "curl"), original); err != nil {
		t.Fatal(err)
	}
	body := `#!/usr/bin/env bash
set -u
s="$FAKE_STATE"
url="${@: -1}"
if [[ "$url" == */health || "$url" == */v1/executions:contract ]]
then
  n=$(( $(cat "$s/health-curl-count" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$s/health-curl-count"
  if [[ "$n" == 3 ]]
  then
    rm -f "$FAKE_HOST_ROOT/etc/execution-substrate/healthcheck.env"
  fi
fi
exec "$(dirname "$0")/curl-original" "$@"
`
	if err := os.WriteFile(filepath.Join(h.bin, "curl"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func wantHostState(es, nomad string) map[string]any {
	services := map[string]any{
		"ags": "active", "ars": "active", "docker": "active", "egs": "active", "es": es,
		"nomad": nomad, "spire-agent": "active", "spire-server": "active", "vault": "active",
	}
	esHealth, contract := "ready", "200"
	if es != "active" {
		esHealth = "error: curl: (7) Failed to connect"
		contract = esHealth
	}
	health := map[string]any{
		"https://127.0.0.1:8444/health":                 "ready",
		"https://127.0.0.1:8445/health":                 esHealth,
		"https://127.0.0.1:8445/v1/executions:contract": contract,
	}
	return map[string]any{"services": services, "health": health}
}

func restoreRefusal(stderr string) string {
	return strings.TrimSuffix(stderr, "\n")
}

func applyRollbackFailure(t *testing.T, h *upgradeHost) map[string]any {
	t.Helper()
	stdout, stderr, code := h.apply()
	if code != 1 || !strings.Contains(stderr, "result rollback_failed") {
		t.Fatalf("apply exited %d, want rollback_failed\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	t.Logf("refusal: %s", strings.TrimSpace(stderr))
	_, summary := readSummary(t, h)
	if summary["result"] != "rollback_failed" {
		t.Fatalf("summary result %v, want rollback_failed", summary["result"])
	}
	return summary
}

func restoredEntries(t *testing.T, value any) []map[string]any {
	return objectList(t, value)
}

func TestRemoteAlphaUpgradeESRestoreTriesEveryFile(t *testing.T) {
	t.Run("a middle file that cannot be put back leaves the others back and services stopped", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		before := h.snapshot()
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		h.clearCalls()
		middleRel := "usr/local/bin/es-runtime-support"
		middle := h.path(middleRel)
		replaceWithNonEmptyDir(t, middle)
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := rollbackJSON(t, stdout)
		result := objectValue(t, report["restored"], "rollback restored")
		if got := stringList(t, result["absent_at_backup"]); len(got) != 0 {
			t.Fatalf("absent_at_backup %v, want none", got)
		}
		if got := stringList(t, result["removed"]); !reflect.DeepEqual(got, []string{"/etc/nomad.d/tls"}) {
			t.Fatalf("removed %v, want [/etc/nomad.d/tls]", got)
		}
		failed := objectList(t, result["failed"])
		if len(failed) != 1 || failed[0]["path"] != middle || fmt.Sprint(failed[0]["error"]) == "" {
			t.Fatalf("failed %v, want only %s with an error", failed, middle)
		}
		restored := restoredEntries(t, result["restored"])
		var paths []string
		for _, entry := range restored {
			if entry["changed"] != true {
				t.Fatalf("restored entry %v, want changed true", entry)
			}
			paths = append(paths, fmt.Sprint(entry["path"]))
		}
		wantPaths := []string{
			h.path("etc/execution-substrate/es.json"),
			h.path("usr/local/lib/execution-substrate/bin/es"),
			h.path("etc/nomad.d/nomad.hcl"),
		}
		if !reflect.DeepEqual(paths, wantPaths) {
			t.Fatalf("restored %v, want %v", paths, wantPaths)
		}
		if want := wantHostState("inactive", "inactive"); !reflect.DeepEqual(report["after"], want) {
			t.Fatalf("after %v, want %v", report["after"], want)
		}
		wantError := "remote alpha ES upgrade refused: restore failed: 1 path(s) not back: " + middle
		if got := restoreRefusal(stderr); got != wantError {
			t.Fatalf("error line %q, want %q", got, wantError)
		}
		after := h.snapshot()
		for path, entry := range before {
			if path == middleRel || strings.HasPrefix(path, middleRel+"/") {
				continue
			}
			if after[path] != entry {
				t.Errorf("%s: before %q, after %q", path, entry, after[path])
			}
		}
		for path := range after {
			if _, ok := before[path]; ok {
				continue
			}
			if upgradeLeftovers.MatchString(path) || path == middleRel || strings.HasPrefix(path, middleRel+"/") {
				continue
			}
			t.Errorf("%s is new after the failed rollback", path)
		}
		wantStops := []string{"systemctl stop es", "systemctl stop nomad"}
		if stops := h.calls("systemctl stop"); !reflect.DeepEqual(stops, wantStops) {
			t.Fatalf("stop calls %v, want es and nomad once each", stops)
		}
		if starts := h.calls("systemctl start"); len(starts) != 0 {
			t.Fatalf("the failed rollback started services: %v", starts)
		}
		if active := h.calls("systemctl is-active"); len(active) != 3 {
			t.Fatalf("is-active calls %v, want 3 (one proof per stop and one state read)", active)
		}
		if curls := h.calls("curl"); len(curls) != 3 {
			t.Fatalf("curl calls %v, want 3 (one health state read)", curls)
		}
	})

	t.Run("two files that fail are both named", func(t *testing.T) {
		dir := t.TempDir()
		names := []string{"a", "b", "c", "d"}
		full := make([]string, len(names))
		for i, name := range names {
			full[i] = filepath.Join(dir, name)
			if err := os.WriteFile(full[i], []byte("old "+name+"\n"), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		backupDir := filepath.Join(t.TempDir(), "backup")
		args := []string{"backup", "--backup-dir", backupDir}
		for _, path := range full {
			args = append(args, "--path", path)
		}
		if _, stderr, code := runUpgradeESPython(t, args...); code != 0 {
			t.Fatalf("backup exited %d: %s", code, stderr)
		}
		for _, i := range []int{0, 3} {
			if err := os.WriteFile(full[i], []byte("new "+names[i]+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		replaceWithNonEmptyDir(t, full[1])
		replaceWithNonEmptyDir(t, full[2])
		stdout, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("restore exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := parseJSONOutput(t, "restore output", stdout)
		var restoredPaths []string
		for _, entry := range objectList(t, report["restored"]) {
			if entry["changed"] != true {
				t.Fatalf("restored entry %v, want changed true", entry)
			}
			restoredPaths = append(restoredPaths, fmt.Sprint(entry["path"]))
		}
		if !reflect.DeepEqual(restoredPaths, []string{full[0], full[3]}) {
			t.Fatalf("restored %v, want %v", restoredPaths, []string{full[0], full[3]})
		}
		var failedPaths []string
		for _, entry := range objectList(t, report["failed"]) {
			if fmt.Sprint(entry["error"]) == "" {
				t.Fatalf("failed entry %v has no error", entry)
			}
			failedPaths = append(failedPaths, fmt.Sprint(entry["path"]))
		}
		if !reflect.DeepEqual(failedPaths, []string{full[1], full[2]}) {
			t.Fatalf("failed %v, want %v", failedPaths, []string{full[1], full[2]})
		}
		wantError := "remote alpha ES upgrade refused: restore failed: 2 path(s) not back: " + full[1] + ", " + full[2]
		if got := restoreRefusal(stderr); got != wantError {
			t.Fatalf("error line %q, want %q", got, wantError)
		}
		for _, i := range []int{0, 3} {
			data, err := os.ReadFile(full[i])
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != "old "+names[i]+"\n" || modeOf(t, full[i]) != 0o640 {
				t.Fatalf("%s holds %q mode %04o after restore", full[i], data, modeOf(t, full[i]))
			}
		}
	})

	t.Run("five files that fail are all named and the line ends there", func(t *testing.T) {
		dir := t.TempDir()
		full := make([]string, 5)
		for i := range full {
			full[i] = filepath.Join(dir, fmt.Sprintf("file-%d", i))
			if err := os.WriteFile(full[i], []byte("old\n"), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		backupDir := filepath.Join(t.TempDir(), "backup")
		args := []string{"backup", "--backup-dir", backupDir}
		for _, path := range full {
			args = append(args, "--path", path)
		}
		if _, stderr, code := runUpgradeESPython(t, args...); code != 0 {
			t.Fatalf("backup exited %d: %s", code, stderr)
		}
		for _, path := range full {
			replaceWithNonEmptyDir(t, path)
		}
		stdout, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("restore exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := parseJSONOutput(t, "restore output", stdout)
		failed := objectList(t, report["failed"])
		if len(failed) != 5 {
			t.Fatalf("failed %v, want five paths", failed)
		}
		for i, entry := range failed {
			if entry["path"] != full[i] || fmt.Sprint(entry["error"]) == "" {
				t.Fatalf("failed[%d] = %v, want %s with an error", i, entry, full[i])
			}
		}
		wantError := "remote alpha ES upgrade refused: restore failed: 5 path(s) not back: " + strings.Join(full, ", ")
		if got := restoreRefusal(stderr); got != wantError {
			t.Fatalf("error line %q, want %q", got, wantError)
		}
	})

	t.Run("seven files that fail name five and count the others", func(t *testing.T) {
		dir := t.TempDir()
		full := make([]string, 7)
		for i := range full {
			full[i] = filepath.Join(dir, fmt.Sprintf("file-%d", i))
			if err := os.WriteFile(full[i], []byte("old\n"), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		backupDir := filepath.Join(t.TempDir(), "backup")
		args := []string{"backup", "--backup-dir", backupDir}
		for _, path := range full {
			args = append(args, "--path", path)
		}
		if _, stderr, code := runUpgradeESPython(t, args...); code != 0 {
			t.Fatalf("backup exited %d: %s", code, stderr)
		}
		for _, path := range full {
			replaceWithNonEmptyDir(t, path)
		}
		direct := esRulesProbe[map[string]any](t, `
import json, sys
print(json.dumps(m.restore_files(sys.argv[2])))
`, backupDir)
		if failed := objectList(t, direct["failed"]); len(failed) != 7 {
			t.Fatalf("direct restore_files failed %v, want seven paths", failed)
		}
		if restored := stringList(t, direct["restored"]); len(restored) != 0 {
			t.Fatalf("direct restore_files restored %v, want none", restored)
		}
		stdout, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("restore exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := parseJSONOutput(t, "restore output", stdout)
		failed := objectList(t, report["failed"])
		if len(failed) != 7 {
			t.Fatalf("failed %v, want seven paths", failed)
		}
		for i, entry := range failed {
			if entry["path"] != full[i] || fmt.Sprint(entry["error"]) == "" {
				t.Fatalf("failed[%d] = %v, want %s with an error", i, entry, full[i])
			}
		}
		wantError := "remote alpha ES upgrade refused: restore failed: 7 path(s) not back: " +
			strings.Join(full[:5], ", ") + " and 2 others"
		if got := restoreRefusal(stderr); got != wantError {
			t.Fatalf("error line %q, want %q", got, wantError)
		}
	})
}

func TestRemoteAlphaUpgradeESRestoreChecksModeOwnerAndGroupAfterWrite(t *testing.T) {
	for _, field := range []string{"sha256", "mode", "uid", "gid"} {
		t.Run(field, func(t *testing.T) {
			got := esRulesProbe[map[string]any](t, `
import json, os, sys
field = sys.argv[2]
os.mkdir("host")
m.HOST_ROOT = os.path.abspath("host")
target = os.path.abspath("target")
with open(target, "w") as handle:
    handle.write("old\n")
os.chmod(target, 0o640)
backup = os.path.abspath("backup")
m.backup_files(backup, [target])
with open(target, "w") as handle:
    handle.write("new\n")
os.chmod(target, 0o600)
real_record = m.file_record
calls = []
def changed_record(path):
    record, data = real_record(path)
    calls.append(path)
    if len(calls) == 2:
        if field == "mode":
            record["mode"] = "0600"
        elif field == "sha256":
            record["sha256"] = "0" * 64
        elif field == "uid":
            record["uid"] = record["uid"] + 4242
        else:
            record["gid"] = record["gid"] + 4242
    return record, data
m.file_record = changed_record
result = m.restore_files(backup)
with open(target) as handle:
    current = handle.read()
mode = format(os.stat(target).st_mode & 0o777, "04o")
print(json.dumps({"result": result, "calls": len(calls), "current": current, "mode": mode, "target": target}))
`, field)
			if got["calls"] != float64(2) {
				t.Fatalf("file_record calls %v, want 2", got["calls"])
			}
			if got["current"] != "old\n" || got["mode"] != "0640" {
				t.Fatalf("the file holds %q mode %v, want old content mode 0640", got["current"], got["mode"])
			}
			result := objectValue(t, got["result"], "restore_files result")
			if restored := objectList(t, result["restored"]); len(restored) != 0 {
				t.Fatalf("restored %v, want none", restored)
			}
			failed := objectList(t, result["failed"])
			if len(failed) != 1 || failed[0]["path"] != got["target"] {
				t.Fatalf("failed %v, want %v", failed, got["target"])
			}
			if !strings.Contains(fmt.Sprint(failed[0]["error"]), "does not match its backup after the restore") {
				t.Fatalf("failed error %q does not name the mismatch", failed[0]["error"])
			}
			t.Logf("failed: %s", failed[0]["error"])
		})
	}
}

func TestRemoteAlphaUpgradeESRemoveCreatedTriesEveryPath(t *testing.T) {
	t.Run("every created path is tried", func(t *testing.T) {
		got := esRulesProbe[map[string]any](t, `
import json, os
root = os.path.abspath("host")
m.HOST_ROOT = root
for name in ("a", "b", "c"):
    os.makedirs(os.path.join(root, name, "dir"))
    with open(os.path.join(root, name, "dir", "keep"), "w") as handle:
        handle.write("keep")
    open(os.path.join(root, name, "nomad.hcl"), "w").close()  # never an empty folder
real_rmtree = m.shutil.rmtree
failed_path = os.path.join(root, "b", "dir")
def rmtree(path, *args, **kwargs):
    if path == failed_path:
        raise OSError("cannot remove b")
    return real_rmtree(path, *args, **kwargs)
m.shutil.rmtree = rmtree
result = m.remove_created(["/a/dir", "/b/dir", "/c/dir"])
exists = [os.path.exists(os.path.join(root, name, "dir")) for name in ("a", "b", "c")]
print(json.dumps({"result": result, "exists": exists}))
`)
		result := objectValue(t, got["result"], "remove_created result")
		if removed := stringList(t, result["removed"]); !reflect.DeepEqual(removed, []string{"/a/dir", "/c/dir"}) {
			t.Fatalf("removed %v, want [/a/dir /c/dir]", removed)
		}
		failed := objectList(t, result["failed"])
		if len(failed) != 1 || failed[0]["path"] != "/b/dir" || fmt.Sprint(failed[0]["error"]) != "cannot remove b" {
			t.Fatalf("failed %v, want /b/dir with its error", failed)
		}
		if exists := boolList(t, got["exists"]); !reflect.DeepEqual(exists, []bool{false, true, false}) {
			t.Fatalf("exists %v, want [false true false]", exists)
		}
	})

	t.Run("a created path that cannot be removed fails the restore", func(t *testing.T) {
		got := esRulesProbe[map[string]any](t, `
import json, os
root = os.path.abspath("host")
m.HOST_ROOT = root
os.makedirs(os.path.join(root, "etc"))
target = os.path.join(root, "target")
with open(target, "w") as handle:
    handle.write("old\n")
os.chmod(target, 0o600)
backup = os.path.abspath("backup")
m.backup_files(backup, [target])
with open(target, "w") as handle:
    handle.write("new\n")
paths = ["/a/dir", "/b/dir", "/c/dir"]
m.CREATED_BY_APPLY = tuple(paths)
for name in ("a", "b", "c"):
    os.makedirs(os.path.join(root, name, "dir"))
    with open(os.path.join(root, name, "dir", "keep"), "w") as handle:
        handle.write("keep")
    open(os.path.join(root, name, "nomad.hcl"), "w").close()  # never an empty folder
m.write_new_file(os.path.join(backup, "created.json"), json.dumps(paths) + "\n")
starts = []
m.stop_service = lambda name: None
def fake_run(args, **kwargs):
    starts.append(args)
    return m.Completed(args, 0, "active\n", "")
m.run = fake_run
m.wait_for = lambda pred, seconds, step=2: pred()
m.live_nomad_addr = lambda: "http://127.0.0.1:4646"
m.nomad_leader_named = lambda addr: True
real_rmtree = m.shutil.rmtree
failed_path = os.path.join(root, "b", "dir")
def rmtree(path, *args, **kwargs):
    if path == failed_path:
        raise OSError("cannot remove b")
    return real_rmtree(path, *args, **kwargs)
m.shutil.rmtree = rmtree
answer = {}
try:
    m.restore_host(backup, lambda message: None)
except m.RestoreFailed as exc:
    answer = {"error": str(exc), "result": exc.result}
with open(target) as handle:
    restored_data = handle.read()
exists = [os.path.exists(os.path.join(root, name, "dir")) for name in ("a", "b", "c")]
print(json.dumps({"answer": answer, "starts": len(starts), "restored_data": restored_data, "exists": exists}))
`)
		answer := objectValue(t, got["answer"], "restore_host answer")
		if answer["error"] != "restore failed: 1 path(s) not back: /b/dir" {
			t.Fatalf("restore_host error %v", answer["error"])
		}
		result := objectValue(t, answer["result"], "restore_host result")
		if restored := stringList(t, result["absent_at_backup"]); len(restored) != 0 {
			t.Fatalf("absent_at_backup %v, want none", restored)
		}
		if removed := stringList(t, result["removed"]); !reflect.DeepEqual(removed, []string{"/a/dir", "/c/dir"}) {
			t.Fatalf("removed %v, want [/a/dir /c/dir]", removed)
		}
		failed := objectList(t, result["failed"])
		if len(failed) != 1 || failed[0]["path"] != "/b/dir" || fmt.Sprint(failed[0]["error"]) != "cannot remove b" {
			t.Fatalf("failed %v, want /b/dir with its error", failed)
		}
		if got["restored_data"] != "old\n" {
			t.Fatalf("target holds %q, want old content", got["restored_data"])
		}
		if got["starts"] != float64(0) {
			t.Fatalf("restore started %v services, want none", got["starts"])
		}
		if exists := boolList(t, got["exists"]); !reflect.DeepEqual(exists, []bool{false, true, false}) {
			t.Fatalf("exists %v, want [false true false]", exists)
		}
	})
}

// A created path counts as gone only when it is gone. Every other answer is a
// failed removal, after which Nomad and ES stay stopped.
func TestRemoteAlphaUpgradeESRemoveCreatedBelievesOnlyAGonePath(t *testing.T) {
	got := esRulesProbe[map[string]map[string]any](t, `
import errno, json, os, shutil
real_lstat, real_listdir, real_fsync, real_rmtree = os.lstat, os.listdir, os.fsync, shutil.rmtree
# Each row: is the path there, and what each question or step answers instead
# of the truth ("hides": the list leaves the path out; "empty": it names nothing;
# "nothing": the removal reports success and does nothing).
rows = {
    "there": (True, {}),
    "gone": (False, {}),
    "folder gone": (None, {}),
    "hidden from the look": (True, {"look": errno.ENOENT}),
    "hidden from the list": (True, {"list": "hides"}),
    "look refused": (True, {"look": errno.EACCES}),
    "look finds nothing, list refused": (True, {"look": errno.ENOENT, "list": errno.EACCES}),
    "look and list find nothing": (True, {"look": errno.ENOENT, "list": errno.ENOENT}),
    "look finds nothing, list empty": (True, {"look": errno.ENOENT, "list": "empty"}),
    "removal does nothing": (True, {"removal": "nothing"}),
    "removal does nothing, list empty": (True, {"removal": "nothing", "list": "empty"}),
    "flush fails": (True, {"flush": errno.EIO}),
}
answer = {}
for number, (row, (there, false)) in enumerate(rows.items()):
    m.HOST_ROOT = os.path.abspath(str(number))
    target = m.host(m.NOMAD_TLS_DIR)
    folder, name = os.path.split(target)
    if there is None:
        os.mkdir(m.HOST_ROOT)
    else:
        os.makedirs(os.path.join(folder, name + ".old"))  # a neighbour never counts
    if there:
        os.mkdir(target)
        open(os.path.join(target, "key.pem"), "w").close()
    flushed = []
    def lstat(path, *args, **kwargs):
        if "look" in false and path == target:
            raise OSError(false["look"], os.strerror(false["look"]), path)
        return real_lstat(path, *args, **kwargs)
    def listdir(path="."):
        if "list" in false and path == folder:
            if false["list"] == "empty":
                return []
            if false["list"] != "hides":
                raise OSError(false["list"], os.strerror(false["list"]), path)
            return [entry for entry in real_listdir(path) if entry != name]
        return real_listdir(path)
    def fsync(fd):
        if "flush" in false:
            raise OSError(false["flush"], os.strerror(false["flush"]), folder)
        real_fsync(fd)
        flushed.append(os.path.samestat(os.fstat(fd), os.stat(folder)) and not os.path.exists(target))
    def rmtree(path, *args, **kwargs):
        if false.get("removal") != "nothing":
            real_rmtree(path, *args, **kwargs)
    os.lstat, os.listdir, os.fsync, shutil.rmtree = lstat, listdir, fsync, rmtree
    try:
        result = m.remove_created([m.NOMAD_TLS_DIR])
    finally:
        os.lstat, os.listdir, os.fsync, shutil.rmtree = real_lstat, real_listdir, real_fsync, real_rmtree
    errors = [failed["error"].replace(m.HOST_ROOT, "") for failed in result["failed"]]
    answer[row] = {"removed": result["removed"], "errors": errors, "there": os.path.exists(target), "flushed gone": flushed}
print(json.dumps(answer))
`)
	for row, want := range map[string]string{
		"there":                            "map[errors:[] flushed gone:[true] removed:[/etc/nomad.d/tls] there:false]",
		"gone":                             "map[errors:[] flushed gone:[true] removed:[] there:false]",
		"folder gone":                      "map[errors:[[Errno 2] No such file or directory: '/etc/nomad.d'] flushed gone:[] removed:[] there:false]",
		"hidden from the look":             "map[errors:[no such file, although its folder lists it] flushed gone:[false] removed:[] there:true]",
		"hidden from the list":             "map[errors:[] flushed gone:[true] removed:[/etc/nomad.d/tls] there:false]",
		"look refused":                     "map[errors:[[Errno 13] Permission denied: '/etc/nomad.d/tls'] flushed gone:[] removed:[] there:true]",
		"look finds nothing, list refused": "map[errors:[[Errno 13] Permission denied: '/etc/nomad.d'] flushed gone:[false] removed:[] there:true]",
		"look and list find nothing":       "map[errors:[[Errno 2] No such file or directory: '/etc/nomad.d'] flushed gone:[false] removed:[] there:true]",
		"look finds nothing, list empty":   "map[errors:[its folder lists nothing, not even nomad.hcl] flushed gone:[false] removed:[] there:true]",
		"removal does nothing":             "map[errors:[removed, although its folder still lists it] flushed gone:[false] removed:[] there:true]",
		"removal does nothing, list empty": "map[errors:[its folder lists nothing, not even nomad.hcl] flushed gone:[false] removed:[] there:true]",
		"flush fails":                      "map[errors:[[Errno 5] Input/output error: '/etc/nomad.d'] flushed gone:[] removed:[] there:false]",
	} {
		if result := fmt.Sprint(got[row]); result != want {
			t.Errorf("%s: %s, want %s", row, result, want)
		}
	}
	if len(got) != 12 {
		t.Errorf("%d rows ran, want 12", len(got))
	}
}

func TestRemoteAlphaUpgradeESRollbackFailedReportsAfterRollback(t *testing.T) {
	t.Run("a service that does not stop", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("acl-check-fails", "")
		h.mark("fail-stop-es", "1")
		summary := applyRollbackFailure(t, h)
		if !strings.Contains(fmt.Sprint(summary["rollback_failure"]), "Failed to stop es") {
			t.Fatalf("rollback_failure %v", summary["rollback_failure"])
		}
		if want := wantHostState("active", "active"); !reflect.DeepEqual(summary["after_rollback"], want) {
			t.Fatalf("after_rollback %v, want %v", summary["after_rollback"], want)
		}
		wantRollback := map[string]any{"restored": []any{}, "absent_at_backup": []any{}, "removed": []any{}}
		if !reflect.DeepEqual(summary["rollback"], wantRollback) {
			t.Fatalf("rollback %v, want nothing put back in it", summary["rollback"])
		}
	})

	t.Run("a file that cannot be put back", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("acl-check-fails", "")
		wrapACLSetupCheck(t, h, `rm -rf "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
mkdir -p "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
printf keep > "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support/keep"`)
		target := h.path("usr/local/bin/es-runtime-support")
		summary := applyRollbackFailure(t, h)
		if want := wantHostState("inactive", "inactive"); !reflect.DeepEqual(summary["after_rollback"], want) {
			t.Fatalf("after_rollback %v, want %v", summary["after_rollback"], want)
		}
		if !strings.Contains(fmt.Sprint(summary["rollback_failure"]), target) {
			t.Fatalf("rollback_failure %v does not name %s", summary["rollback_failure"], target)
		}
		rollback := objectValue(t, summary["rollback"], "rollback")
		if removed := stringList(t, rollback["removed"]); !reflect.DeepEqual(removed, []string{"/etc/nomad.d/tls"}) {
			t.Fatalf("removed %v, want [/etc/nomad.d/tls]", removed)
		}
		failed := objectList(t, rollback["failed"])
		if len(failed) != 1 || failed[0]["path"] != target || fmt.Sprint(failed[0]["error"]) == "" {
			t.Fatalf("failed %v, want only %s with an error", failed, target)
		}
		var restoredPaths []string
		for _, entry := range objectList(t, rollback["restored"]) {
			if entry["changed"] != true {
				t.Fatalf("restored entry %v, want changed true", entry)
			}
			restoredPaths = append(restoredPaths, fmt.Sprint(entry["path"]))
		}
		wantPaths := []string{
			h.path("etc/execution-substrate/es.json"),
			h.path("usr/local/lib/execution-substrate/bin/es"),
			h.path("etc/nomad.d/nomad.hcl"),
		}
		if !reflect.DeepEqual(restoredPaths, wantPaths) {
			t.Fatalf("restored %v, want %v", restoredPaths, wantPaths)
		}
	})

	t.Run("a service that does not start", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("placement-fails", "")
		h.mark("fail-start-es-once", "")
		summary := applyRollbackFailure(t, h)
		if !strings.Contains(fmt.Sprint(summary["rollback_failure"]), "systemctl start es failed") {
			t.Fatalf("rollback_failure %v", summary["rollback_failure"])
		}
		if want := wantHostState("inactive", "active"); !reflect.DeepEqual(summary["after_rollback"], want) {
			t.Fatalf("after_rollback %v, want %v", summary["after_rollback"], want)
		}
		rollback := objectValue(t, summary["rollback"], "rollback")
		if failed, ok := rollback["failed"]; ok && len(objectList(t, failed)) != 0 {
			t.Fatalf("rollback failed %v, want none", failed)
		}
		if removed := stringList(t, rollback["removed"]); !reflect.DeepEqual(removed, []string{"/etc/nomad.d/tls"}) {
			t.Fatalf("removed %v, want [/etc/nomad.d/tls]", removed)
		}
		restored := objectList(t, rollback["restored"])
		if len(restored) != 4 {
			t.Fatalf("restored %v, want four files", restored)
		}
	})

	t.Run("a Nomad without a leader", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("acl-check-fails", "")
		h.mark("leader-starts", "1")
		summary := applyRollbackFailure(t, h)
		if !strings.Contains(fmt.Sprint(summary["rollback_failure"]), "named no leader at http://127.0.0.1:4646") {
			t.Fatalf("rollback_failure %v", summary["rollback_failure"])
		}
		want := wantHostState("active", "active")
		want["nomad_leader"] = "none at http://127.0.0.1:4646"
		if !reflect.DeepEqual(summary["after_rollback"], want) {
			t.Fatalf("after_rollback %v, want %v", summary["after_rollback"], want)
		}
		rollback := objectValue(t, summary["rollback"], "rollback")
		if failed, ok := rollback["failed"]; ok && len(objectList(t, failed)) != 0 {
			t.Fatalf("rollback failed %v, want none", failed)
		}
		if removed := stringList(t, rollback["removed"]); !reflect.DeepEqual(removed, []string{"/etc/nomad.d/tls"}) {
			t.Fatalf("removed %v, want [/etc/nomad.d/tls]", removed)
		}
		restoredPaths := []string{}
		for _, entry := range objectList(t, rollback["restored"]) {
			if entry["changed"] != true {
				t.Fatalf("restored entry %v, want changed true", entry)
			}
			restoredPaths = append(restoredPaths, fmt.Sprint(entry["path"]))
		}
		wantPaths := []string{
			h.path("etc/execution-substrate/es.json"),
			h.path("usr/local/lib/execution-substrate/bin/es"),
			h.path("usr/local/bin/es-runtime-support"),
			h.path("etc/nomad.d/nomad.hcl"),
		}
		if !reflect.DeepEqual(restoredPaths, wantPaths) {
			t.Fatalf("restored %v, want %v", restoredPaths, wantPaths)
		}
	})

	t.Run("the state cannot be read after a failed restore", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("acl-check-fails", "")
		wrapACLSetupCheck(t, h, `rm -rf "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
mkdir -p "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
printf keep > "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support/keep"
rm -f "$FAKE_HOST_ROOT/etc/execution-substrate/healthcheck.env"`)
		target := h.path("usr/local/bin/es-runtime-support")
		summary := applyRollbackFailure(t, h)
		failure := fmt.Sprint(summary["rollback_failure"])
		if !strings.Contains(failure, target) || strings.Contains(failure, "healthcheck.env") {
			t.Fatalf("rollback_failure %q lost the first error %s", failure, target)
		}
		after := objectValue(t, summary["after_rollback"], "after_rollback")
		wantState := wantHostState("inactive", "inactive")
		if !reflect.DeepEqual(after["services"], wantState["services"]) {
			t.Fatalf("after_rollback services %v, want %v", after["services"], wantState["services"])
		}
		if _, ok := after["health"]; ok {
			t.Fatalf("after_rollback %v holds health answers it could not read", after)
		}
		if len(after) != 2 {
			t.Fatalf("after_rollback %v, want the services and the read error", summary["after_rollback"])
		}
		errText := fmt.Sprint(after["error"])
		t.Logf("after_rollback error: %s", errText)
		if !strings.HasPrefix(errText, "health: ") || !strings.Contains(errText, "healthcheck.env") {
			t.Fatalf("after_rollback error %q does not name the unreadable health answers and healthcheck.env", errText)
		}
		rollback := objectValue(t, summary["rollback"], "rollback")
		failed := objectList(t, rollback["failed"])
		if len(failed) != 1 || failed[0]["path"] != target {
			t.Fatalf("failed %v, want only %s", failed, target)
		}
	})

	t.Run("a folder stands where es.json belongs", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("acl-check-fails", "")
		wrapACLSetupCheck(t, h, `rm -rf "$FAKE_HOST_ROOT/etc/execution-substrate/es.json"
mkdir -p "$FAKE_HOST_ROOT/etc/execution-substrate/es.json"
printf keep > "$FAKE_HOST_ROOT/etc/execution-substrate/es.json/keep"`)
		summary := applyRollbackFailure(t, h)
		target := h.path("etc/execution-substrate/es.json")
		if !strings.Contains(fmt.Sprint(summary["rollback_failure"]), target) {
			t.Fatalf("rollback_failure %v does not name %s", summary["rollback_failure"], target)
		}
		after := objectValue(t, summary["after_rollback"], "after_rollback")
		wantServices := wantHostState("inactive", "inactive")["services"]
		if !reflect.DeepEqual(after["services"], wantServices) {
			t.Fatalf("after_rollback services %v, want %v", after["services"], wantServices)
		}
		if _, ok := after["health"]; ok {
			t.Fatalf("after_rollback %v holds health answers it could not read", after)
		}
		if len(after) != 2 {
			t.Fatalf("after_rollback %v, want the services and the read error", summary["after_rollback"])
		}
		errText := fmt.Sprint(after["error"])
		t.Logf("after_rollback error: %s", errText)
		if !strings.HasPrefix(errText, "health: ") || !strings.Contains(errText, "es.json") ||
			!strings.Contains(errText, "not a regular file") {
			t.Fatalf("after_rollback error %q does not name health and es.json with its error", errText)
		}
	})

	t.Run("the services cannot be read and the health answers can", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		wrapSystemctlForStateRead(t, h)
		h.env["PYTHONUTF8"] = "1"
		h.mark("acl-check-fails", "")
		h.mark("fail-stop-es", "1")
		wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-state-unreadable"`)
		summary := applyRollbackFailure(t, h)
		if !strings.Contains(fmt.Sprint(summary["rollback_failure"]), "Failed to stop es") {
			t.Fatalf("rollback_failure %v is not the stop failure", summary["rollback_failure"])
		}
		after := objectValue(t, summary["after_rollback"], "after_rollback")
		if _, ok := after["services"]; ok {
			t.Fatalf("after_rollback %v holds services it could not read", after)
		}
		wantHealth := wantHostState("active", "active")["health"]
		if !reflect.DeepEqual(after["health"], wantHealth) {
			t.Fatalf("after_rollback health %v, want %v", after["health"], wantHealth)
		}
		if len(after) != 2 {
			t.Fatalf("after_rollback %v, want the health answers and the read error", summary["after_rollback"])
		}
		errText := fmt.Sprint(after["error"])
		t.Logf("after_rollback error: %s", errText)
		if !strings.HasPrefix(errText, "services: ") || !strings.Contains(errText, "codec") {
			t.Fatalf("after_rollback error %q does not name the unreadable services and why", errText)
		}
	})

	t.Run("apply after a failed restore reads the health state once without waiting", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("acl-check-fails", "")
		wrapACLSetupCheck(t, h, `: > "$FAKE_STATE/calls.log"
rm -rf "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
mkdir -p "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
printf keep > "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support/keep"`)
		summary := applyRollbackFailure(t, h)
		target := h.path("usr/local/bin/es-runtime-support")
		if !strings.Contains(fmt.Sprint(summary["rollback_failure"]), target) {
			t.Fatalf("rollback_failure %v does not name %s", summary["rollback_failure"], target)
		}
		wantState := wantHostState("inactive", "inactive")
		if !reflect.DeepEqual(summary["after_rollback"], wantState) {
			t.Fatalf("after_rollback %v, want %v", summary["after_rollback"], wantState)
		}
		wantCurls := []string{
			"curl https://127.0.0.1:8445/health",
			"curl https://127.0.0.1:8445/v1/executions:contract",
			"curl https://127.0.0.1:8444/health",
		}
		if curls := h.calls("curl"); !reflect.DeepEqual(curls, wantCurls) {
			t.Fatalf("curl calls %v, want one health read %v", curls, wantCurls)
		}
	})
}

func TestRemoteAlphaUpgradeESRollbackAndRestoreFailPrintJSON(t *testing.T) {
	t.Run("restore by hand", func(t *testing.T) {
		dir := t.TempDir()
		names := []string{"before", "middle", "after"}
		full := make([]string, len(names))
		for i, name := range names {
			full[i] = filepath.Join(dir, name)
			if err := os.WriteFile(full[i], []byte("old "+name+"\n"), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		backupDir := filepath.Join(t.TempDir(), "backup")
		args := []string{"backup", "--backup-dir", backupDir}
		for _, path := range full {
			args = append(args, "--path", path)
		}
		if _, stderr, code := runUpgradeESPython(t, args...); code != 0 {
			t.Fatalf("backup exited %d: %s", code, stderr)
		}
		for _, i := range []int{0, 2} {
			if err := os.WriteFile(full[i], []byte("new\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		replaceWithNonEmptyDir(t, full[1])
		stdout, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("restore exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := parseJSONOutput(t, "restore output", stdout)
		failed := objectList(t, report["failed"])
		if len(failed) != 1 || failed[0]["path"] != full[1] || fmt.Sprint(failed[0]["error"]) == "" {
			t.Fatalf("failed %v, want only %s with an error", failed, full[1])
		}
		var restoredPaths []string
		for _, entry := range objectList(t, report["restored"]) {
			if entry["changed"] != true {
				t.Fatalf("restored entry %v, want changed true", entry)
			}
			restoredPaths = append(restoredPaths, fmt.Sprint(entry["path"]))
		}
		if !reflect.DeepEqual(restoredPaths, []string{full[0], full[2]}) {
			t.Fatalf("restored %v, want %v", restoredPaths, []string{full[0], full[2]})
		}
		wantError := "remote alpha ES upgrade refused: restore failed: 1 path(s) not back: " + full[1]
		if got := restoreRefusal(stderr); got != wantError {
			t.Fatalf("error line %q, want %q", got, wantError)
		}
	})

	t.Run("rollback by hand", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		h.clearCalls()
		target := h.path("usr/local/bin/es-runtime-support")
		replaceWithNonEmptyDir(t, target)
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := rollbackJSON(t, stdout)
		result := objectValue(t, report["restored"], "rollback restored")
		failed := objectList(t, result["failed"])
		if len(failed) != 1 || failed[0]["path"] != target || fmt.Sprint(failed[0]["error"]) == "" {
			t.Fatalf("restored.failed %v, want only %s with an error", failed, target)
		}
		if want := wantHostState("inactive", "inactive"); !reflect.DeepEqual(report["after"], want) {
			t.Fatalf("after %v, want %v", report["after"], want)
		}
		if !strings.Contains(stdout, "es and nomad stopped for the restore") {
			t.Fatalf("rollback did not print its events before the JSON:\n%s", stdout)
		}
		wantError := "remote alpha ES upgrade refused: restore failed: 1 path(s) not back: " + target
		if got := restoreRefusal(stderr); got != wantError {
			t.Fatalf("error line %q, want %q", got, wantError)
		}
		if starts := h.calls("systemctl start"); len(starts) != 0 {
			t.Fatalf("the failed rollback started services: %v", starts)
		}
	})

	t.Run("rollback by hand when the health state cannot be read", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		target := h.path("usr/local/bin/es-runtime-support")
		replaceWithNonEmptyDir(t, target)
		if err := os.Remove(h.path("etc/execution-substrate/healthcheck.env")); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := rollbackJSON(t, stdout)
		after := objectValue(t, report["after"], "rollback after")
		wantServices := wantHostState("inactive", "inactive")["services"]
		if !reflect.DeepEqual(after["services"], wantServices) {
			t.Fatalf("after services %v, want %v", after["services"], wantServices)
		}
		if _, ok := after["health"]; ok {
			t.Fatalf("after %v holds health answers it could not read", after)
		}
		if len(after) != 2 {
			t.Fatalf("after %v, want the services and the read error", after)
		}
		errText := fmt.Sprint(after["error"])
		t.Logf("after error: %s", errText)
		if !strings.HasPrefix(errText, "health: ") || !strings.Contains(errText, "healthcheck.env") {
			t.Fatalf("after error %q does not name the unreadable health answers and healthcheck.env", errText)
		}
		wantError := "remote alpha ES upgrade refused: restore failed: 1 path(s) not back: " + target
		if got := restoreRefusal(stderr); got != wantError {
			t.Fatalf("error line %q, want %q", got, wantError)
		}
	})

	t.Run("rollback by hand when a service does not stop", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		h.clearCalls()
		h.mark("fail-stop-es", "0")
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if !strings.Contains(stderr, "Failed to stop es") {
			t.Fatalf("error line %q does not name the stop failure", stderr)
		}
		report := rollbackJSON(t, stdout)
		wantResult := map[string]any{"restored": []any{}, "absent_at_backup": []any{}, "removed": []any{}}
		if !reflect.DeepEqual(report["restored"], wantResult) {
			t.Fatalf("restored %v, want nothing put back", report["restored"])
		}
		if want := wantHostState("active", "active"); !reflect.DeepEqual(report["after"], want) {
			t.Fatalf("after %v, want %v", report["after"], want)
		}
	})
}

func TestRemoteAlphaUpgradeESHealthAfterRestoreNeedsReadableState(t *testing.T) {
	refusal := func(after map[string]any) string {
		return fmt.Sprintf("remote alpha ES upgrade refused: the host's state could not be read in full (%v), after the rollback", after["error"])
	}

	t.Run("rollback exits 1 when the services cannot be read after a good restore", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		wrapSystemctlForStateRead(t, h)
		h.env["PYTHONUTF8"] = "1"
		h.mark("services-state-unreadable", "")
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := rollbackJSON(t, stdout)
		after := objectValue(t, report["after"], "rollback after")
		wantHealth := wantHostState("active", "active")["health"]
		if !reflect.DeepEqual(after["health"], wantHealth) {
			t.Fatalf("after health %v, want %v", after["health"], wantHealth)
		}
		if _, ok := after["services"]; ok {
			t.Fatalf("after %v holds services it could not read", after)
		}
		if len(after) != 2 {
			t.Fatalf("after %v, want the health answers and the read error", after)
		}
		errText := fmt.Sprint(after["error"])
		t.Logf("after error: %s", errText)
		if !strings.HasPrefix(errText, "services: ") || !strings.Contains(errText, "codec") {
			t.Fatalf("after error %q does not name the unreadable services and why", errText)
		}
		if got := strings.TrimSpace(stderr); got != refusal(after) {
			t.Fatalf("rollback error line %q, want %q", got, refusal(after))
		}
	})

	t.Run("apply records rolled_back_unhealthy when the services cannot be read after a good restore", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		wrapSystemctlForStateRead(t, h)
		h.env["PYTHONUTF8"] = "1"
		h.mark("acl-check-fails", "")
		wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-state-unreadable"`)
		stdout, stderr, code := h.apply()
		if code != 1 || !strings.Contains(stderr, "apply failed; result rolled_back_unhealthy") {
			t.Fatalf("apply exited %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		_, summary := readSummary(t, h)
		report := printedReport(t, "apply output", stdout)
		wantHealth := wantHostState("active", "active")["health"]
		check := func(label string, raw any) {
			t.Helper()
			after := objectValue(t, raw, label)
			if _, ok := after["services"]; ok {
				t.Fatalf("%s %v holds services it could not read", label, after)
			}
			if !reflect.DeepEqual(after["health"], wantHealth) {
				t.Fatalf("%s health %v, want %v", label, after["health"], wantHealth)
			}
			if len(after) != 2 {
				t.Fatalf("%s %v, want the health answers and the read error", label, after)
			}
			errText := fmt.Sprint(after["error"])
			if !strings.HasPrefix(errText, "services: ") || !strings.Contains(errText, "codec") {
				t.Fatalf("%s error %q does not name the unreadable services and why", label, errText)
			}
		}
		if summary["result"] != "rolled_back_unhealthy" || report["result"] != "rolled_back_unhealthy" {
			t.Fatalf("results summary %v printed %v, want rolled_back_unhealthy", summary["result"], report["result"])
		}
		if !strings.Contains(fmt.Sprint(summary["failure"]), "nomad_acl_setup.sh check failed") {
			t.Fatalf("failure %v is not the intended acl check failure", summary["failure"])
		}
		check("summary after_rollback", summary["after_rollback"])
		check("printed after_rollback", report["after_rollback"])
	})

	t.Run("rollback exits 1 when the health answers cannot be read the second time", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		wrapCurlForSecondHealthRead(t, h)
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := rollbackJSON(t, stdout)
		after := objectValue(t, report["after"], "rollback after")
		wantServices := wantHostState("active", "active")["services"]
		if !reflect.DeepEqual(after["services"], wantServices) {
			t.Fatalf("after services %v, want %v", after["services"], wantServices)
		}
		if _, ok := after["health"]; ok {
			t.Fatalf("after %v holds health answers it could not read", after)
		}
		if len(after) != 2 {
			t.Fatalf("after %v, want the services and the read error", after)
		}
		errText := fmt.Sprint(after["error"])
		t.Logf("after error: %s", errText)
		if !strings.HasPrefix(errText, "health: ") || !strings.Contains(errText, "healthcheck.env") {
			t.Fatalf("after error %q does not name the unreadable health answers and healthcheck.env", errText)
		}
		if got := strings.TrimSpace(stderr); got != refusal(after) {
			t.Fatalf("rollback error line %q, want %q", got, refusal(after))
		}
	})

	t.Run("rollback exits 1 when the health answers cannot be read before they are ready", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		if err := os.Remove(h.path("etc/execution-substrate/healthcheck.env")); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		report := rollbackJSON(t, stdout)
		after := objectValue(t, report["after"], "rollback after")
		wantServices := wantHostState("active", "active")["services"]
		if !reflect.DeepEqual(after["services"], wantServices) {
			t.Fatalf("after services %v, want %v", after["services"], wantServices)
		}
		if _, ok := after["health"]; ok {
			t.Fatalf("after %v holds health answers it could not read", after)
		}
		if len(after) != 2 {
			t.Fatalf("after %v, want the services and the read error", after)
		}
		errText := fmt.Sprint(after["error"])
		t.Logf("after error: %s", errText)
		if !strings.HasPrefix(errText, "health: ") || !strings.Contains(errText, "healthcheck.env") {
			t.Fatalf("after error %q does not name the unreadable health answers and healthcheck.env", errText)
		}
		if got := strings.TrimSpace(stderr); got != refusal(after) {
			t.Fatalf("rollback error line %q, want %q", got, refusal(after))
		}
	})
}

func TestRemoteAlphaUpgradeESGoodRollbackOutputIsUnchanged(t *testing.T) {
	t.Run("restore by hand prints and acts as before", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "es.json")
		if err := os.WriteFile(target, []byte("old\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		backupDir := filepath.Join(t.TempDir(), "backup")
		args := []string{"backup", "--backup-dir", backupDir, "--path", target}
		if _, stderr, code := runUpgradeESPython(t, args...); code != 0 {
			t.Fatalf("backup exited %d: %s", code, stderr)
		}
		if err := os.WriteFile(target, []byte("new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
		if code != 0 || stderr != "" {
			t.Fatalf("restore exited %d stderr %q\nstdout %s", code, stderr, stdout)
		}
		want := fmt.Sprintf("{\"restored\": [{\"path\": %q, \"changed\": true}], \"absent_at_backup\": []}\n", target)
		if stdout != want {
			t.Fatalf("restore stdout changed:\n%s\nwant\n%s", stdout, want)
		}
		data, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "old\n" || modeOf(t, target) != 0o640 {
			t.Fatalf("restored file holds %q mode %04o", data, modeOf(t, target))
		}
	})

	t.Run("rollback by hand prints and acts as before", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, _ := readSummary(t, h)
		h.clearCalls()
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 0 || stderr != "" {
			t.Fatalf("rollback exited %d stderr %q\nstdout %s", code, stderr, stdout)
		}
		if got := normalizeUpgradeOutput(h, stdout); got != goodRollbackStdout {
			t.Fatalf("rollback stdout changed:\n%s\nwant\n%s", got, goodRollbackStdout)
		}
	})

	t.Run("apply records the same good rollback", func(t *testing.T) {
		h := newUpgradeHost(t, buildConfigCheckBeforePathRule(t, "esconfigcheck"))
		h.mark("acl-check-fails", "")
		_, stderr, code := h.apply()
		if code != 1 || !strings.Contains(stderr, "result rolled_back") {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		_, summary := readSummary(t, h)
		if summary["result"] != "rolled_back" {
			t.Fatalf("result %v, want rolled_back", summary["result"])
		}
		if problem, ok := summary["after_rollback_problem"]; ok {
			t.Fatalf("after_rollback_problem %v after a good rollback", problem)
		}
		if !strings.Contains(fmt.Sprint(summary["failure"]), "nomad_acl_setup.sh check failed") {
			t.Fatalf("failure %v is not the intended acl check failure", summary["failure"])
		}
		wantRollback := map[string]any{
			"absent_at_backup": []any{},
			"removed":          []any{"/etc/nomad.d/tls"},
			"restored": []any{
				map[string]any{"path": h.path("etc/execution-substrate/es.json"), "changed": true},
				map[string]any{"path": h.path("usr/local/lib/execution-substrate/bin/es"), "changed": true},
				map[string]any{"path": h.path("usr/local/bin/es-runtime-support"), "changed": true},
				map[string]any{"path": h.path("etc/nomad.d/nomad.hcl"), "changed": true},
			},
		}
		if !reflect.DeepEqual(summary["rollback"], wantRollback) {
			t.Fatalf("rollback record %v, want %v", summary["rollback"], wantRollback)
		}
		if want := wantHostState("active", "active"); !reflect.DeepEqual(summary["after_rollback"], want) {
			t.Fatalf("after_rollback %v, want %v", summary["after_rollback"], want)
		}
		var events []string
		for _, event := range objectList(t, summary["events"]) {
			events = append(events, normalizeUpgradeOutput(h, fmt.Sprint(event["event"])))
		}
		wantEvents := []string{
			"backup written to <ROOT>/var/backups/execution-substrate-es-upgrade/<BACKUP>",
			"es stopped",
			"Nomad's TLS material issued in /etc/nomad.d/tls; server key SHA-256 <PIN>",
			"nomad.hcl with the tls block validated",
			"nomad stopped",
			"tls block added to nomad.hcl",
			"nomad started on HTTPS with a named leader",
			"nomad ACLs provisioned again (nomad_acl_setup.sh provision, which ends with its check)",
			"nomad can place ES's jobs (nomad_acl_setup.sh placement)",
			"es.json migrated",
			"es and es-runtime-support installed",
			"es started",
			"ES's and AGS's /health answer ready and ES's contract 200",
			"nomad tls: tls=1.3 server_name=server.global.nomad key=pinned",
			"apply failed: Refusal('nomad_acl_setup.sh check failed: nomad acl check: failed'); rolling back",
			"es and nomad stopped for the restore",
			"files restored from <ROOT>/var/backups/execution-substrate-es-upgrade/<BACKUP>; removed ['/etc/nomad.d/tls']",
			"nomad and es started",
			"nomad has a named leader at http://127.0.0.1:4646",
		}
		if !reflect.DeepEqual(events, wantEvents) {
			t.Fatalf("events changed:\n%q\nwant\n%q", events, wantEvents)
		}
	})
}
