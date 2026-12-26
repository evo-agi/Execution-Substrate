package app_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runLocalStartRulesPythonOK(t *testing.T, program string, args ...string) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	commandArgs := append([]string{"-I", "-B", "-c", program}, args...)
	command := exec.Command(python, commandArgs...)
	command.Env = auditControlledScriptEnv(t, "PYTHONDONTWRITEBYTECODE=1")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("the Python scenario failed: %v\n%s", err, output)
	}
	return string(output)
}

func runLocalStartRulesHostCheckCLI(t *testing.T, repo string, args ...string) (string, string, int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	commandArgs := append([]string{"-I", "-X", "utf8", filepath.Join(repo, "scripts", "internal", "service_paths_host_check.py")}, args...)
	command := exec.Command(python, commandArgs...)
	command.Env = auditControlledScriptEnv(t)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err = command.Run()
	code := 0
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("the host check could not run: %v", err)
		}
		code = exit.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func writeLocalStartRulesFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func readLocalStartRulesJSON(t *testing.T, data []byte, value any) {
	t.Helper()
	if err := json.Unmarshal(data, value); err != nil {
		t.Fatal(err)
	}
}

// TestLocalStartRulesHostCheckArgumentsAndConfig holds the argument and
// config rules of scripts/internal/service_paths_host_check.py: the usage
// line, what --list prints and in which order, that it checks no files,
// missing or malformed or non-UTF-8 configs, the config file's own refusal
// before its contents, and that every path is formed before any path is
// looked at.
func TestLocalStartRulesHostCheckArgumentsAndConfig(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(workspace, "proof")
	if err := os.Mkdir(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	me := strconv.Itoa(os.Geteuid())
	usage := "Service start refused: usage: service_paths_host_check.py <ars|egs|ags|es> <config>" +
		" <numeric UID the service runs as> <numeric UID of the launcher>\n"
	writeConfig := func(t *testing.T, name string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(configDir, name)
		writeLocalStartRulesFile(t, path, data, mode)
		return path
	}
	t.Run("valid config accepted silently", func(t *testing.T) {
		config := writeConfig(t, "egs.json", []byte("{}\n"), 0o600)
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "egs", config, me, me)
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 with no output", code, stdout, stderr)
		}
	})
	for _, test := range []struct {
		name string
		args []string
	}{
		{"no arguments", nil},
		{"three arguments", []string{"ars", "config", "0"}},
		{"five arguments", []string{"ars", "config", "0", "0", "extra"}},
		{"unknown service", []string{"cgs", "config", "0", "0"}},
		{"alphabetic UID", []string{"ars", "config", "uid", "0"}},
		{"negative UID", []string{"ars", "config", "-1", "0"}},
		{"eleven digit UID", []string{"ars", "config", "12345678901", "0"}},
		{"non ASCII digits", []string{"ars", "config", "\u0661\u0662\u0663", "0"}},
		{"alphabetic launcher UID", []string{"ars", "config", "0", "uid"}},
		{"eleven digit launcher UID", []string{"ars", "config", "0", "12345678901"}},
	} {
		t.Run(test.name+" is refused as usage", func(t *testing.T) {
			stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, test.args...)
			if code != 1 || stdout != "" || stderr != usage {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, usage)
			}
		})
	}
	t.Run("ten digit service and launcher UIDs accepted", func(t *testing.T) {
		config := writeConfig(t, "egs-ten.json", []byte("{}\n"), 0o600)
		for _, test := range []struct {
			name string
			args []string
		}{
			{"service UID", []string{"egs", config, "9999999999", me}},
			{"launcher UID", []string{"egs", config, me, "9999999999"}},
		} {
			stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, test.args...)
			if code != 0 || stdout != "" || stderr != "" {
				t.Fatalf("%s: exit=%d stdout=%q stderr=%q, want exit 0 with no output", test.name, code, stdout, stderr)
			}
		}
	})
	t.Run("list prints state.dir first and checks no path", func(t *testing.T) {
		missing := filepath.Join(workspace, "missing")
		config := writeConfig(t, "es-list.json", []byte(fmt.Sprintf(
			`{"tls":{"key_file":%q},"state":{"dir":%q},"execution":{"staging_root_dir":%q,"results_root_dir":%q}}`,
			filepath.Join(missing, "key"), filepath.Join(missing, "state"), " "+filepath.Join(missing, "stage")+"/ ", filepath.Join(missing, "results"))), 0o600)
		if err := os.Chmod(config, 0o666); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "--list", "es", config)
		want := "state.dir\t" + filepath.Join(missing, "state") + "\n" +
			"tls.key_file\t" + filepath.Join(missing, "key") + "\n" +
			"execution.staging_root_dir\t" + filepath.Join(missing, "stage") + "\n" +
			"execution.results_root_dir\t" + filepath.Join(missing, "results") + "\n"
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 and %q", code, stdout, stderr, want)
		}
	})
	t.Run("list trims white space but not U+001C to U+001F", func(t *testing.T) {
		missing := filepath.Join(workspace, "missing-trim")
		data, err := json.Marshal(map[string]any{
			"state": map[string]any{"dir": filepath.Join(missing, "state")},
			"execution": map[string]any{
				"staging_root_dir": "  " + filepath.Join(missing, "stage") + "\x1d  ",
				"results_root_dir": filepath.Join(missing, "results"),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		config := writeConfig(t, "es-trim.json", data, 0o600)
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "--list", "es", config)
		want := "state.dir\t" + filepath.Join(missing, "state") + "\n" +
			"execution.staging_root_dir\t" + filepath.Join(missing, "stage") + "\x1d\n" +
			"execution.results_root_dir\t" + filepath.Join(missing, "results") + "\n"
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 and %q", code, stdout, stderr, want)
		}
	})
	t.Run("list walks nested objects and lists and skips empty or non-string files", func(t *testing.T) {
		config := writeConfig(t, "ags-list.json", []byte(
			`{"tls":{"key_file":"/k","cert_file":"","client_ca_file":5},`+
				`"dependencies":{"execution_governance":{"client_key_file":"/nested"},`+
				`"list":[{"root_ca_file":"/list/ca"}]},"notafile":"/nope"}`), 0o600)
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "--list", "ags", config)
		want := "tls.key_file\t/k\n" +
			"dependencies.execution_governance.client_key_file\t/nested\n" +
			"dependencies.list.0.root_ca_file\t/list/ca\n"
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
	t.Run("list skips empty or non-string storage fields", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty":      `{"storage":{"root_dir":"","runtime_dir":"   ","index_file":""}}`,
			"wrongtypes": `{"storage":{"root_dir":5,"runtime_dir":[],"index_file":6}}`,
			"notobject":  `{"storage":[]}`,
		} {
			t.Run(name, func(t *testing.T) {
				config := writeConfig(t, "ars-list-"+name+".json", []byte(body), 0o600)
				stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "--list", "ars", config)
				if code != 0 || stdout != "" || stderr != "" {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 with no output", code, stdout, stderr)
				}
			})
		}
	})
	for name, body := range map[string]string{
		"no state":          `{}`,
		"empty state":       `{"state":{}}`,
		"empty state.dir":   `{"state":{"dir":""}}`,
		"numeric state.dir": `{"state":{"dir":7}}`,
		"list state":        `{"state":[]}`,
	} {
		t.Run("es "+name+" refused", func(t *testing.T) {
			config := writeConfig(t, "es-state-"+strings.ReplaceAll(name, " ", "-")+".json", []byte(body), 0o600)
			want := "ES start refused: state.dir is not set in " + config +
				": ES keeps its trust floor there; set it and run `es state init` once (.docs/system_overview/configuration.md, \"state\")\n"
			stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "es", config, me, me)
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
			}
		})
	}
	t.Run("non-object config refused", func(t *testing.T) {
		config := writeConfig(t, "ars-array.json", []byte("[]\n"), 0o600)
		want := "ARS start refused: cannot read the ARS config " + config + ": it is not a JSON object\n"
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
	t.Run("malformed JSON refused in one line", func(t *testing.T) {
		config := writeConfig(t, "ags-bad.json", []byte("not json\n"), 0o600)
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ags", config, me, me)
		prefix := "AGS start refused: cannot read the AGS config " + config + ": "
		if code != 1 || stdout != "" || strings.Count(stderr, "\n") != 1 || !strings.HasPrefix(stderr, prefix) ||
			strings.Contains(stderr, "Traceback") {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want one line with prefix %q", code, stdout, stderr, prefix)
		}
	})
	t.Run("invalid UTF-8 names the byte and the guide of the service", func(t *testing.T) {
		data := append([]byte(`{"tls":{"key_file":"/k`), 0xff)
		data = append(data, []byte(`"}}`)...)
		config := writeConfig(t, "ars-utf8.json", data, 0o600)
		offset := bytes.IndexByte(data, 0xff)
		want := fmt.Sprintf("ARS start refused: the ARS config %s is not valid UTF-8 (byte %d: invalid start byte):"+
			" write it in UTF-8 (.docs/system_overview/configuration.md, \"Paths a service trusts\")\n", config, offset)
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
	t.Run("missing, linked and non-file configs refused", func(t *testing.T) {
		guide := ` (.docs/system_overview/configuration.md, "Paths a service trusts")` + "\n"
		missing := filepath.Join(configDir, "missing.json")
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", missing, me, me)
		want := "ARS start refused: the config file " + missing + " does not exist on this host: name the file" + guide
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("missing config: exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
		valid := writeConfig(t, "valid.json", []byte("{}\n"), 0o600)
		link := filepath.Join(configDir, "config-link.json")
		if err := os.Symlink(valid, link); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code = runLocalStartRulesHostCheckCLI(t, repo, "ars", link, me, me)
		want = "ARS start refused: the config file " + link + " is a symbolic link on this host: name the config file by a path with no link in it" + guide
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("linked config: exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
		folder := filepath.Join(configDir, "config-dir")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code = runLocalStartRulesHostCheckCLI(t, repo, "ars", folder, me, me)
		want = "ARS start refused: the config file " + folder + " is not a regular file on this host: name the file" + guide
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("folder config: exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
	if os.Geteuid() != 0 {
		t.Run("unreadable config refused without a traceback", func(t *testing.T) {
			config := writeConfig(t, "ars-unreadable.json", []byte("{}\n"), 0o600)
			if err := os.Chmod(config, 0o000); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
			prefix := "ARS start refused: cannot read the ARS config " + config + ": "
			if code != 1 || stdout != "" || strings.Count(stderr, "\n") != 1 || !strings.HasPrefix(stderr, prefix) ||
				strings.Contains(stderr, "Traceback") {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want one line with prefix %q", code, stdout, stderr, prefix)
			}
		})
	}
	for _, test := range []struct {
		name, mode string
		mask       os.FileMode
	}{
		{"group write", "0620", 0o620},
		{"other write", "0602", 0o602},
	} {
		t.Run("config "+test.name+" refused", func(t *testing.T) {
			config := writeConfig(t, "ars-mode-"+test.name+".json", []byte("{}\n"), 0o600)
			if err := os.Chmod(config, test.mask); err != nil {
				t.Fatal(err)
			}
			want := "ARS start refused: the config file " + config + " on this host has mode " + test.mode +
				": remove its group and other write permission (chmod go-w) (.docs/system_overview/configuration.md, \"Paths a service trusts\")\n"
			stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
			}
		})
	}
	t.Run("config folder is judged before its malformed contents", func(t *testing.T) {
		folder := filepath.Join(workspace, "loose")
		if err := os.Mkdir(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(folder, 0o775); err != nil {
			t.Fatal(err)
		}
		config := filepath.Join(folder, "ars.json")
		writeLocalStartRulesFile(t, config, []byte("not json\n"), 0o600)
		want := "ARS start refused: " + folder + ", above the config file " + config +
			" on this host, has mode 0775: remove its group and other write permission, or move the config file" +
			" (.docs/system_overview/configuration.md, \"Paths a service trusts\")\n"
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
	t.Run("all path forms are checked before any path is looked at", func(t *testing.T) {
		missing := filepath.Join(workspace, "missing-paths")
		config := writeConfig(t, "ars-order.json", []byte(fmt.Sprintf(
			`{"tls":{"key_file":%q},"storage":{"root_dir":%q,"index_file":""}}`,
			filepath.Join(missing, "key"), filepath.Join(missing, "a:b"))), 0o600)
		want := "ARS start refused: storage.root_dir " + filepath.Join(missing, "a:b") + " in " + config +
			" contains a colon, which `docker run -v` reads as a separator: name the folder by a path without one" +
			" (.docs/system_overview/configuration.md, \"Paths a service trusts\")\n"
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
	t.Run("relative and control-character config paths refused", func(t *testing.T) {
		want := "ARS start refused: the config file ars.json must be an absolute path without a trailing slash," +
			" . or .. (.docs/system_overview/configuration.md, \"Paths a service trusts\")\n"
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", "ars.json", me, me)
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
		bad := filepath.Join(configDir, "bad\u0085.json")
		want = "ARS start refused: the config file contains a control character, such as a line break or a tab: name the file by a path without one" +
			" (.docs/system_overview/configuration.md, \"Paths a service trusts\")\n"
		stdout, stderr, code = runLocalStartRulesHostCheckCLI(t, repo, "ars", bad, me, me)
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
}

// TestLocalStartRulesHostCheckPathForms holds check_form for a path that is
// not state.dir: absolute, normal form, no colon or control character, valid
// UTF-8 without U+FFFD or a lone surrogate.
func TestLocalStartRulesHostCheckPathForms(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	me := strconv.Itoa(os.Geteuid())
	configDir := filepath.Join(workspace, "proof")
	if err := os.Mkdir(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guide := ` (.docs/system_overview/configuration.md, "Paths a service trusts")` + "\n"
	valid := filepath.Join(workspace, "key")
	writeLocalStartRulesFile(t, valid, nil, 0o600)
	t.Run("valid file accepted", func(t *testing.T) {
		config := filepath.Join(configDir, "form-ok.json")
		data, err := json.Marshal(map[string]any{"tls": map[string]any{"key_file": valid}})
		if err != nil {
			t.Fatal(err)
		}
		writeLocalStartRulesFile(t, config, data, 0o600)
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 with no output", code, stdout, stderr)
		}
	})
	ordinary := []struct {
		name, value, why string
	}{
		{"root path", "/", "must be an absolute path without a trailing slash, . or .."},
		{"dot dot component", workspace + "/a/../b", "must be an absolute path without a trailing slash, . or .."},
		{"doubled slash", workspace + "//b", "must be an absolute path without a trailing slash, . or .."},
		{"trailing slash", workspace + "/b/", "must be an absolute path without a trailing slash, . or .."},
		{"relative path", "relative/key", "must be an absolute path without a trailing slash, . or .."},
		{"dot path", ".", "must be an absolute path without a trailing slash, . or .."},
		{"leading doubled slash", "//tmp/key", "must be an absolute path without a trailing slash, . or .."},
	}
	for _, test := range ordinary {
		t.Run(test.name+" refused", func(t *testing.T) {
			config := filepath.Join(configDir, "form-"+strings.ReplaceAll(test.name, " ", "-")+".json")
			data, err := json.Marshal(map[string]any{"tls": map[string]any{"key_file": test.value}})
			if err != nil {
				t.Fatal(err)
			}
			writeLocalStartRulesFile(t, config, data, 0o600)
			want := "ARS start refused: tls.key_file " + test.value + " in " + config + " " + test.why + guide
			stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
			}
		})
	}
	special := []struct {
		name, value, want string
	}{
		{"colon", workspace + "/a:b", "tls.key_file " + workspace + "/a:b in CONFIG contains a colon," +
			" which `docker run -v` reads as a separator: name the file by a path without one"},
		{"NUL", workspace + "/a\x00b", "tls.key_file in CONFIG contains a NUL character, which no path on this host can hold: name the file"},
		{"line break", workspace + "/a\nb", "tls.key_file in CONFIG contains a control character," +
			" such as a line break or a tab: name the file by a path without one"},
		{"tab", workspace + "/a\tb", "tls.key_file in CONFIG contains a control character," +
			" such as a line break or a tab: name the file by a path without one"},
		{"C1 control", workspace + "/a\u0085b", "tls.key_file in CONFIG contains a control character," +
			" such as a line break or a tab: name the file by a path without one"},
		{"U+FFFD", workspace + "/a\ufffdb", "tls.key_file in CONFIG holds U+FFFD or an escaped lone surrogate" +
			" such as \\udc80: name the file by a path in valid UTF-8 without U+FFFD"},
	}
	for _, test := range special {
		t.Run(test.name+" refused", func(t *testing.T) {
			config := filepath.Join(configDir, "form-special-"+strings.ReplaceAll(test.name, " ", "-")+".json")
			data, err := json.Marshal(map[string]any{"tls": map[string]any{"key_file": test.value}})
			if err != nil {
				t.Fatal(err)
			}
			writeLocalStartRulesFile(t, config, data, 0o600)
			want := "ARS start refused: " + strings.ReplaceAll(test.want, "CONFIG", config) + guide
			stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
			}
		})
	}
	t.Run("escaped lone surrogate refused", func(t *testing.T) {
		config := filepath.Join(configDir, "form-surrogate.json")
		data := []byte(fmt.Sprintf(`{"tls":{"key_file":%q}}`, workspace+"/a\\udc80b"))
		data = bytes.ReplaceAll(data, []byte(`\\udc80`), []byte(`\udc80`))
		writeLocalStartRulesFile(t, config, data, 0o600)
		want := "ARS start refused: tls.key_file in " + config +
			" holds U+FFFD or an escaped lone surrogate such as \\udc80: name the file by a path in valid UTF-8 without U+FFFD" + guide
		stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
		if code != 1 || stdout != "" || stderr != want {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
		}
	})
	t.Run("ars storage root is not shortened before the form check", func(t *testing.T) {
		folder := filepath.Join(workspace, "ars-root-form")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		storage := filepath.Join(folder, "storage")
		runtime := filepath.Join(folder, "runtime")
		if err := os.Mkdir(storage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(runtime, 0o700); err != nil {
			t.Fatal(err)
		}
		index := filepath.Join(folder, "index.json")
		writeLocalStartRulesFile(t, index, []byte("{}\n"), 0o600)
		key := filepath.Join(folder, "key.pem")
		writeLocalStartRulesFile(t, key, nil, 0o600)
		for _, test := range []struct {
			name  string
			value string
		}{
			{"trailing slash", storage + "/"},
			{"dot dot in the middle", folder + "/unused/../storage"},
			{"leading white space", " " + storage},
		} {
			t.Run(test.name+" refused", func(t *testing.T) {
				config := filepath.Join(folder, "config-"+strings.ReplaceAll(test.name, " ", "-")+".json")
				data, err := json.Marshal(map[string]any{
					"tls": map[string]any{"key_file": key},
					"storage": map[string]any{
						"root_dir":    test.value,
						"runtime_dir": runtime,
						"index_file":  index,
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				writeLocalStartRulesFile(t, config, data, 0o600)
				want := "ARS start refused: storage.root_dir " + test.value + " in " + config +
					" must be an absolute path without a trailing slash, . or .." + guide
				stdout, stderr, code := runLocalStartRulesHostCheckCLI(t, repo, "ars", config, me, me)
				if code != 1 || stdout != "" || stderr != want {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
				}
			})
		}
	})
}

// TestLocalStartRulesHostCheckOwnershipModesAndFolders holds the host
// check's path and folder rules: who may own a path or a folder above it, the
// launcher's ownership for ordinary paths and not for state.dir, that
// state.dir itself is left to ES, both write bits alone with and without the
// sticky bit, symlinks and wrong types, and permission errors as one line.
func TestLocalStartRulesHostCheckOwnershipModesAndFolders(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	program := `
import contextlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile

spec = importlib.util.spec_from_file_location("hostcheck", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
REAL_OS = os
WORKSPACE = sys.argv[2]
EUID = os.geteuid()
sys.platform = "darwin"
PATHS_GUIDE = ' (.docs/system_overview/configuration.md, "Paths a service trusts")'
STATE_GUIDE = ' (.docs/system_overview/configuration.md, "state")'
BT = chr(96)

class StatView:
    def __init__(self, original, overrides):
        self.original = original
        self.overrides = overrides
    def __getattr__(self, name):
        if name in self.overrides:
            return self.overrides[name]
        return getattr(self.original, name)

class ProxyOS:
    def __init__(self, rules):
        self.rules = rules
    def __getattr__(self, name):
        return getattr(REAL_OS, name)
    def lstat(self, path):
        rule = self.rules.get(path)
        if rule == "FileNotFoundError":
            raise FileNotFoundError(2, "No such file or directory", path)
        if rule == "PermissionError":
            raise PermissionError(13, "Permission denied", path)
        if rule == "OSError":
            raise OSError(5, "Input/output error", path)
        info = REAL_OS.lstat(path)
        if isinstance(rule, dict):
            return StatView(info, rule)
        return info

def new_case(label):
    return tempfile.mkdtemp(prefix=label + "-", dir=WORKSPACE)

def write_bytes(path, data):
    with open(path, "wb") as handle:
        handle.write(data)
    os.chmod(path, 0o600)

def directory_rule(uid, gid, mode):
    return {"st_uid": uid, "st_gid": gid, "st_mode": stat.S_IFDIR | mode}

def ancestors(path):
    folders = set()
    folder = os.path.dirname(path)
    while True:
        folders.add(folder)
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    return folders

def base_rules(config, target, target_rule=None, extra=None):
    rules = {}
    for folder in ancestors(config) | ancestors(target):
        rules[folder] = directory_rule(0, 0, 0o755)
    rules[config] = {"st_uid": 0, "st_gid": 0}
    if target_rule is not None:
        rules[target] = target_rule
    if extra:
        rules.update(extra)
    return rules

def run_main(service, config, service_uid, launcher_uid):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = module.main([service, config, str(service_uid), str(launcher_uid)])
    return code, out.getvalue(), err.getvalue()

def main_case(service, config, service_uid, launcher_uid, rules):
    module.os = ProxyOS(rules)
    try:
        return run_main(service, config, service_uid, launcher_uid)
    finally:
        module.os = REAL_OS

def expect_ok(name, result):
    code, out, err = result
    if code == 0 and out == "" and err == "":
        return
    raise AssertionError(f"{name}: exit={code} out={out!r} err={err!r}, want exit 0 with no output")

def expect_refused(name, result, want):
    code, out, err = result
    if code == 1 and out == "" and err == want:
        return
    raise AssertionError(f"{name}: exit={code} out={out!r} err={err!r}, want exit 1 with {want!r}")

def ars_file_case(label):
    folder = new_case(label)
    proof = os.path.join(folder, "proof")
    os.mkdir(proof, 0o755)
    tls = os.path.join(proof, "tls")
    os.mkdir(tls, 0o755)
    target = os.path.join(tls, "key")
    write_bytes(target, b"key\n")
    config = os.path.join(proof, "ars.json")
    write_bytes(config, json.dumps({"tls": {"key_file": target}}).encode("utf-8"))
    return proof, tls, target, config

def ars_nested_case(label):
    folder = new_case(label)
    proof = os.path.join(folder, "proof")
    os.mkdir(proof, 0o755)
    first = os.path.join(proof, "a")
    os.mkdir(first, 0o755)
    parent = os.path.join(first, "b")
    os.mkdir(parent, 0o755)
    target = os.path.join(parent, "key")
    write_bytes(target, b"key\n")
    config = os.path.join(proof, "ars.json")
    write_bytes(config, json.dumps({"tls": {"key_file": target}}).encode("utf-8"))
    return proof, first, parent, target, config

def ars_storage_case(label, mode):
    folder = new_case(label)
    proof = os.path.join(folder, "proof")
    os.mkdir(proof, 0o755)
    storage = os.path.join(proof, "storage")
    os.mkdir(storage, 0o700)
    os.chmod(storage, mode)
    config = os.path.join(proof, "ars.json")
    write_bytes(config, json.dumps({"storage": {"root_dir": storage}}).encode("utf-8"))
    return proof, storage, config

def es_state_case(label):
    folder = new_case(label)
    proof = os.path.join(folder, "proof")
    os.mkdir(proof, 0o755)
    parent = os.path.join(proof, "parent")
    os.mkdir(parent, 0o755)
    state = os.path.join(parent, "es-state")
    os.mkdir(state, 0o700)
    config = os.path.join(proof, "es.json")
    write_bytes(config, json.dumps({"state": {"dir": state}}).encode("utf-8"))
    return proof, parent, state, config

def owners_text(service_uid, launcher_uid, service):
    return (
        f"give it to root or to user {service_uid}, the user {service} runs as "
        f"or to user {launcher_uid}, who starts it"
    )

proof, tls, target, config = ars_file_case("owner-file")
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0})
expect_ok("file owned by root", main_case("ars", config, 4242, 4343, rules))
rules = base_rules(config, target, {"st_uid": 4242, "st_gid": 0})
expect_ok("file owned by service", main_case("ars", config, 4242, 4343, rules))
rules = base_rules(config, target, {"st_uid": 4343, "st_gid": 0})
expect_ok("file owned by launcher", main_case("ars", config, 4242, 4343, rules))
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 9999})
expect_ok("file group owner does not decide", main_case("ars", config, 4242, 4343, rules))
rules = base_rules(config, target, {"st_uid": 9999, "st_gid": 0})
want = "ARS start refused: tls.key_file " + target + " on this host belongs to user 9999: " + owners_text(4242, 4343, "ARS") + PATHS_GUIDE + "\n"
expect_refused("file owned by another user", main_case("ars", config, 4242, 4343, rules), want)
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={config: {"st_uid": 9999, "st_gid": 0}})
want = "ARS start refused: the config file " + config + " on this host belongs to user 9999: " + owners_text(4242, 4343, "ARS") + PATHS_GUIDE + "\n"
expect_refused("config file owned by another user", main_case("ars", config, 4242, 4343, rules), want)

rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={tls: directory_rule(4343, 0, 0o755)})
expect_ok("folder owned by launcher", main_case("ars", config, 4242, 4343, rules))
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={tls: directory_rule(9999, 0, 0o755)})
want = (
    "ARS start refused: " + tls + ", above tls.key_file " + target
    + " on this host, belongs to user 9999: " + owners_text(4242, 4343, "ARS") + PATHS_GUIDE + "\n"
)
expect_refused("folder owned by another user", main_case("ars", config, 4242, 4343, rules), want)

proof, parent, state, config = es_state_case("state-owner")
want = (
    "ES start refused: " + parent + ", above state.dir " + state
    + " on this host, belongs to user 4343: give it to root or to user 4242, the user ES runs as"
    + STATE_GUIDE + "\n"
)
rules = base_rules(config, state, {"st_uid": 4242, "st_gid": 0}, extra={parent: directory_rule(4343, 0, 0o755)})
expect_refused("state.dir folder above does not accept launcher", main_case("es", config, 4242, 4343, rules), want)
rules = base_rules(config, state, {"st_uid": 9999, "st_gid": 9999, "st_mode": stat.S_IFDIR | 0o777})
expect_ok("state.dir itself is left to ES", main_case("es", config, 4242, 4343, rules))
rules = base_rules(config, state, "FileNotFoundError")
want = (
    "ES start refused: state.dir " + state + " does not exist on this host: on a new host run "
    + BT + "es state init" + BT + " once before ES first starts" + STATE_GUIDE + "\n"
)
expect_refused("missing state.dir names es state init", main_case("es", config, 4242, 4343, rules), want)
rules = base_rules(config, state, {"st_mode": stat.S_IFREG | 0o600})
want = "ES start refused: state.dir " + state + " is not a folder on this host: name the folder of ES's installation database" + STATE_GUIDE + "\n"
expect_refused("state.dir is a file", main_case("es", config, 4242, 4343, rules), want)

for label, rule in (
    ("file owned by another user", {"st_uid": 9999, "st_gid": 0}),
):
    profile = ars_file_case("file-type-" + label.replace(" ", "-"))
    proof, tls, target, config = profile
    rules = base_rules(config, target, {"st_mode": stat.S_IFLNK | 0o777})
    want = "ARS start refused: tls.key_file " + target + " is a symbolic link on this host: name tls.key_file by a path with no link in it" + PATHS_GUIDE + "\n"
    expect_refused("file is a symbolic link", main_case("ars", config, EUID, EUID, rules), want)
    _, _, folder, folder_config = ars_file_case("file-type-folder")
    os.unlink(folder)
    os.mkdir(folder, 0o700)
    want = "ARS start refused: tls.key_file " + folder + " is not a regular file on this host: name the file" + PATHS_GUIDE + "\n"
    expect_refused("file is a folder", main_case("ars", folder_config, EUID, EUID, base_rules(folder_config, folder)), want)
    rules = base_rules(config, target, "FileNotFoundError")
    want = "ARS start refused: tls.key_file " + target + " does not exist on this host: name the file" + PATHS_GUIDE + "\n"
    expect_refused("file is missing", main_case("ars", config, EUID, EUID, rules), want)
    rules = base_rules(config, target, "PermissionError")
    want = (
        "ARS start refused: cannot check tls.key_file " + target + " on this host: user " + str(EUID)
        + " cannot enter a folder above it: let that user in, or run the launcher as root" + PATHS_GUIDE + "\n"
    )
    expect_refused("permission error names user and action", main_case("ars", config, EUID, EUID, rules), want)
    rules = base_rules(config, target, "OSError")
    want = "ARS start refused: cannot check tls.key_file on this host: [Errno 5] Input/output error: '" + target + "'" + PATHS_GUIDE + "\n"
    expect_refused("other stat error is one line", main_case("ars", config, EUID, EUID, rules), want)

proof, storage, config = ars_storage_case("storage-type", 0o700)
rules = base_rules(config, storage, {"st_mode": stat.S_IFLNK | 0o777})
want = (
    "ARS start refused: storage.root_dir " + storage
    + " is a symbolic link on this host: name storage.root_dir by a path with no link in it" + PATHS_GUIDE + "\n"
)
expect_refused("folder is a symbolic link", main_case("ars", config, EUID, EUID, rules), want)
rules = base_rules(config, storage, {"st_mode": stat.S_IFREG | 0o600})
want = "ARS start refused: storage.root_dir " + storage + " is not a folder on this host: name the folder" + PATHS_GUIDE + "\n"
expect_refused("folder is a file", main_case("ars", config, EUID, EUID, rules), want)
rules = base_rules(config, storage, "FileNotFoundError")
want = "ARS start refused: storage.root_dir " + storage + " does not exist on this host: name the folder" + PATHS_GUIDE + "\n"
expect_refused("folder is missing", main_case("ars", config, EUID, EUID, rules), want)

for mode, accepted in ((0o700, True), (0o750, True), (0o1755, True), (0o720, False), (0o702, False), (0o770, False), (0o707, False)):
    proof, storage, config = ars_storage_case(f"storage-mode-{mode:o}", mode)
    rules = base_rules(config, storage)
    result = main_case("ars", config, EUID, EUID, rules)
    if accepted:
        expect_ok(f"storage mode {mode:04o} accepted", result)
    else:
        want = (
            "ARS start refused: storage.root_dir " + storage + " on this host has mode " + f"{mode:04o}"
            + ": remove its group and other write permission (chmod go-w)" + PATHS_GUIDE + "\n"
        )
        expect_refused(f"storage mode {mode:04o} refused", result, want)
for mode in (0o1770, 0o1707, 0o1777):
    proof, storage, config = ars_storage_case(f"storage-sticky-{mode:o}", mode)
    rules = base_rules(config, storage)
    want = (
        "ARS start refused: storage.root_dir " + storage
        + " on this host is a folder that other users can write, and its sticky bit does not protect the state in it:"
        + " name a folder that other users cannot write" + PATHS_GUIDE + "\n"
    )
    expect_refused(f"sticky state folder {mode:04o} refused", main_case("ars", config, EUID, EUID, rules), want)

proof, tls, target, config = ars_file_case("file-modes")
for mode, accepted in ((0o640, True), (0o600, True), (0o620, False), (0o602, False)):
    os.chmod(target, mode)
    rules = base_rules(config, target)
    result = main_case("ars", config, EUID, EUID, rules)
    if accepted:
        expect_ok(f"file mode {mode:04o} accepted", result)
    else:
        want = (
            "ARS start refused: tls.key_file " + target + " on this host has mode " + f"{mode:04o}"
            + ": remove its group and other write permission (chmod go-w)" + PATHS_GUIDE + "\n"
        )
        expect_refused(f"file mode {mode:04o} refused", result, want)

for mode, accepted in ((0o775, False), (0o757, False), (0o770, False), (0o707, False), (0o1770, True), (0o1707, True), (0o1777, True)):
    proof, first, parent, target, config = ars_nested_case(f"parent-mode-{mode:o}")
    rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={parent: directory_rule(0, 0, mode)})
    result = main_case("ars", config, 4242, 4343, rules)
    if accepted:
        expect_ok(f"parent mode {mode:04o} accepted", result)
    else:
        want = (
            "ARS start refused: " + parent + ", above tls.key_file " + target + " on this host, has mode "
            + f"{mode:04o}" + ": remove its group and other write permission, or move tls.key_file"
            + PATHS_GUIDE + "\n"
        )
        expect_refused(f"parent mode {mode:04o} refused", result, want)

proof, first, parent, target, config = ars_nested_case("parent-symlink")
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={parent: {"st_uid": 0, "st_gid": 0, "st_mode": stat.S_IFLNK | 0o777}})
want = (
    "ARS start refused: " + parent + ", above tls.key_file " + target
    + " on this host, is a symbolic link: name tls.key_file by a path with no link in it" + PATHS_GUIDE + "\n"
)
expect_refused("parent is a symbolic link", main_case("ars", config, 4242, 4343, rules), want)
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={parent: {"st_uid": 0, "st_gid": 0, "st_mode": stat.S_IFREG | 0o600}})
want = (
    "ARS start refused: " + parent + ", above tls.key_file " + target
    + " on this host, is not a folder: name tls.key_file by a path of folders only" + PATHS_GUIDE + "\n"
)
expect_refused("parent is a file", main_case("ars", config, 4242, 4343, rules), want)

proof, first, parent, target, config = ars_nested_case("root-mode")
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={"/": directory_rule(0, 0, 0o777)})
want = (
    "ARS start refused: /, above the config file " + config
    + " on this host, has mode 0777: remove its group and other write permission, or move the config file"
    + PATHS_GUIDE + "\n"
)
expect_refused("root folder is checked", main_case("ars", config, 4242, 4343, rules), want)
rules = base_rules(config, target, {"st_uid": 0, "st_gid": 0}, extra={"/": directory_rule(0, 0, 0o1777)})
expect_ok("sticky root folder accepted", main_case("ars", config, 4242, 4343, rules))
print("host check ownership scenarios ok")
`
	runLocalStartRulesPythonOK(t, program, filepath.Join(repo, "scripts", "internal", "service_paths_host_check.py"), workspace)
}

// TestLocalStartRulesHostCheckMountRules holds the mount table parsing and
// the Linux mount checks of service_paths_host_check.py without reading the
// host's own mount table: record parsing and escapes, which records are kept,
// the one look at a place for its owner, mode and mount, which goes into a
// folder, the retry and error of records_of, source_of's device, prefix,
// preference and missing places, check_fuse's type and user_id boundaries, what
// check_mount says of two mounts at one place, check_mounts' followed set and
// source or hidden calls, a mount that came during the check, a source that was
// moved, how check_hidden holds the way to a hidden source and its place to the
// rule, that check_above refuses a mount in a folder that others can write, and
// that it calls check_mounts only on Linux.
func TestLocalStartRulesHostCheckMountRules(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	program := `
import builtins
import importlib.util
import io
import os
import posixpath
import stat
import sys
import types

spec = importlib.util.spec_from_file_location("hostcheck", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
REAL_OS = os
WORKSPACE = sys.argv[2]

class StatView:
    def __init__(self, original, overrides):
        self.original = original
        self.overrides = overrides
    def __getattr__(self, name):
        if name in self.overrides:
            return self.overrides[name]
        return getattr(self.original, name)

def expect_refusal(name, action, want):
    try:
        action()
    except module.Refusal as error:
        if str(error) == want:
            return
        raise AssertionError(f"{name}: refusal {str(error)!r}, want {want!r}") from error
    except Exception as error:
        raise AssertionError(f"{name}: got {type(error).__name__}: {error}, want refusal {want!r}") from error
    raise AssertionError(f"{name}: accepted, want refusal {want!r}")

def expect_os_error(name, action, want):
    try:
        action()
    except OSError as error:
        if str(error) == want:
            return
        raise AssertionError(f"{name}: error {str(error)!r}, want {want!r}") from error
    except Exception as error:
        raise AssertionError(f"{name}: got {type(error).__name__}: {error}, want OSError {want!r}") from error
    raise AssertionError(f"{name}: accepted, want OSError {want!r}")

if module.MOUNT_TABLE != "/proc/self/mountinfo":
    raise AssertionError(f"MOUNT_TABLE = {module.MOUNT_TABLE!r}, want /proc/self/mountinfo")
if module.GUIDE != '.docs/system_overview/configuration.md, "Paths a service trusts"':
    raise AssertionError(f"GUIDE = {module.GUIDE!r}")
if module.STATE_GUIDE != '.docs/system_overview/configuration.md, "state"':
    raise AssertionError(f"STATE_GUIDE = {module.STATE_GUIDE!r}")
if module.SERVICES != ("ars", "egs", "ags", "es"):
    raise AssertionError(f"SERVICES = {module.SERVICES!r}")

line = "36 35 98:0 /mnt\\040one /mnt\\011two rw,noatime master:1 - ext3 /dev/root rw,errors=continue"
mount = module.Mount(line)
if (mount.id, mount.device, mount.root, mount.point, mount.type, mount.options) != (
    36, "98:0", "/mnt one", "/mnt\ttwo", "ext3", "rw,errors=continue"
):
    raise AssertionError(f"Mount parsed as {vars(mount)!r}")
if module.unescape("\\040\\011\\012\\134") != " \t\n\\":
    raise AssertionError("unescape of the four escapes changed")
if module.unescape("\\055\\040") != "\\055 ":
    raise AssertionError("unescape changed another escape")

records = "\n".join([
    "36 35 98:0 / /mnt rw - ext3 /dev/root rw",
    "bad line",
    "1 2 3 4 5 6 -",
    "37 36 98:1 /root/ /mnt2 rw - ext3 /dev/root rw",
    "38 37 98:2 /gone//deleted /mnt3 rw - ext3 /dev/root rw",
    "39 38 98:3 /plain /mnt4 rw - ext3 /dev/root rw",
    "40 39 98:4 relative /mnt5 rw - ext3 /dev/root rw",
    "41 40 98:5 relative/../x /mnt6 rw - ext3 /dev/root rw",
    "",
])
opened_paths = []
real_open = builtins.open
def fake_open(path, **kwargs):
    opened_paths.append((path, kwargs))
    return io.StringIO(records)
module.MOUNT_TABLE = os.path.join(WORKSPACE, "fake-mountinfo")
module.open = fake_open
try:
    mounts = module.mount_table()
finally:
    module.open = real_open
if [entry.id for entry in mounts] != [36, 39, 40, 41]:
    raise AssertionError(f"mount_table kept {[entry.id for entry in mounts]!r}")
if opened_paths != [(module.MOUNT_TABLE, {"encoding": "utf-8", "errors": "surrogateescape"})]:
    raise AssertionError(f"mount_table opened {opened_paths!r}")

class FakeLookOS:
    # The open that goes into a folder gives 8, or raises not_inside.
    def __init__(self, seen, not_inside):
        self.O_PATH = getattr(REAL_OS, "O_PATH", 0o10000000)
        self.seen = seen
        self.not_inside = not_inside
        self.calls = []
    def __getattr__(self, name):
        return getattr(REAL_OS, name)
    def open(self, path, flags):
        self.calls.append(("open", path, flags))
        if not flags & REAL_OS.O_DIRECTORY:
            return 7
        if self.not_inside:
            raise self.not_inside
        return 8
    def fstat(self, fd):
        self.calls.append(("fstat", fd))
        if isinstance(self.seen, Exception):
            raise self.seen
        return self.seen
    def lstat(self, path):
        self.calls.append(("lstat", path))
        if self.not_inside and path.endswith("/."):
            raise self.not_inside
        return self.seen
    def close(self, fd):
        self.calls.append(("close", fd))

def look_with(platform, seen, facts, not_inside=None):
    fake = FakeLookOS(seen, not_inside)
    def fake_fdinfo(path, **kwargs):
        fake.calls.append(("read", path, kwargs))
        return io.StringIO(facts)
    saved_platform, sys.platform = sys.platform, platform
    module.os, module.open = fake, fake_fdinfo
    try:
        return module.look("/tmp/place")
    finally:
        calls[:] = fake.calls
        sys.platform = saved_platform
        module.os, module.open = REAL_OS, real_open

calls = []
path_flags = getattr(REAL_OS, "O_PATH", 0o10000000) | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC
opened, went_in = ("open", "/tmp/place", path_flags), ("open", "/tmp/place", path_flags | REAL_OS.O_DIRECTORY)
def questions(fd):
    return [("read", f"/proc/self/fdinfo/{fd}", {"encoding": "ascii"}), ("fstat", fd), ("close", fd)]
a_folder, a_file = REAL_OS.stat(WORKSPACE), StatView(REAL_OS.stat(WORKSPACE), {"st_mode": stat.S_IFREG | 0o600})
gone, no_folder = FileNotFoundError(2, "No such file or directory"), NotADirectoryError(20, "Not a directory")
if look_with("linux", a_folder, "pos:\t0\nmnt_id:\t42\n") != (a_folder, 42):
    raise AssertionError("look does not return what is there and its mount")
if calls != [opened, went_in, ("close", 7)] + questions(8):
    raise AssertionError(f"look at a folder asked {calls!r}")
for not_inside in (no_folder, gone):
    if look_with("linux", a_file, "mnt_id:\t42\n", not_inside) != (a_file, 42) or calls != [opened, went_in] + questions(7):
        raise AssertionError(f"look at a file asked {calls!r}")
expect_os_error("look without mnt_id", lambda: look_with("linux", a_folder, "pos:\t0\n"),
                "this kernel does not say which mount holds /tmp/place")
if calls[-1] != ("close", 8):
    raise AssertionError(f"look did not close after an error: {calls!r}")
def expect_there(name, action, why, last):
    """Refuse an answer that nothing is there, or that the user may not go there."""
    try:
        action()
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        raise AssertionError(f"{name}: look says that nothing is there") from None
    except OSError as error:
        if str(error) != f"cannot look at /tmp/place: {why}" or calls[-1] != last:
            raise AssertionError(f"{name}: look gave {error} after {calls!r}")
    else:
        raise AssertionError(f"{name}: look accepted it")
for denied in (gone, no_folder):
    expect_there("a file system that denies what is there", lambda: look_with("linux", denied, "mnt_id:\t42\n"), denied.strerror, ("close", 8))
for denied in (gone, no_folder, PermissionError(13, "Permission denied"), OSError(112, "Host is down")):
    expect_there("a folder that nobody can go into", lambda: look_with("linux", a_folder, "mnt_id:\t42\n", denied), denied.strerror, ("close", 7))
    if not isinstance(denied, PermissionError):
        expect_there("a folder that nobody can go into, outside Linux", lambda: look_with("darwin", a_folder, "", denied), denied.strerror, ("lstat", "/tmp/place/."))
went_in = [("lstat", "/tmp/place"), ("lstat", "/tmp/place/."), ("lstat", "/tmp/place")]
for place, not_inside, want in ((a_file, None, went_in[:1]), (a_folder, None, went_in), (a_folder, PermissionError(13, "Permission denied"), went_in)):
    if look_with("darwin", place, "", not_inside) != (place, 0) or calls != want:
        raise AssertionError(f"look outside Linux asked {calls!r}")

class Mount:
    def __init__(self, ident, device, root, point, kind="ext4", options="", parent=0):
        self.id = ident
        self.parent = parent
        self.device = device
        self.root = root
        self.point = point
        self.type = kind
        self.options = options

class FakeOS:
    def __init__(self, results):
        self.results = results
        self.calls = []
    def lstat(self, path):
        self.calls.append(path)
        value = self.results.get(path)
        if isinstance(value, Exception):
            raise value
        return value

class FakePathFS:
    join = staticmethod(posixpath.join)
    @staticmethod
    def samestat(first, second):
        return first == second

token = object()
fake_os = FakeOS({"/src/dir": token})
fake_os.path = FakePathFS
module.os = fake_os
try:
    source, missing = module.source_of(Mount(1, "0:1", "/", "/mnt"), token, [])
    if (source, missing, fake_os.calls) != ("", [], []):
        raise AssertionError(f"root mount source_of gave {source!r}, {missing!r}, calls {fake_os.calls!r}")
    table = [
        Mount(2, "0:2", "/", "/other"),
        Mount(3, "0:1", "/other", "/x"),
        Mount(4, "0:1", "/sub/dir", "/same"),
        Mount(5, "0:1", "/sub", "/src"),
    ]
    got = module.source_of(Mount(1, "0:1", "/sub/dir", "/mnt"), token, table)
    if got != ("/src/dir", []):
        raise AssertionError(f"source_of gave {got!r}")
    fake_os = FakeOS({"/src/dir": token, "/whole/sub/dir": token})
    fake_os.path = FakePathFS
    module.os = fake_os
    table_with_root = [
        Mount(5, "0:1", "/sub", "/src"),
        Mount(6, "0:1", "/", "/whole"),
        Mount(7, "0:1", "/", "/again"),
    ]
    got = module.source_of(Mount(1, "0:1", "/sub/dir", "/mnt"), token, table_with_root)
    if got != ("/whole/sub/dir", []):
        raise AssertionError(f"source_of preference gave {got!r}")
    fake_os = FakeOS({
        "/gone/dir": FileNotFoundError(2, "No such file or directory"),
        "/nodir/dir": NotADirectoryError(20, "Not a directory"),
    })
    fake_os.path = FakePathFS
    module.os = fake_os
    table_hidden = [
        Mount(8, "0:1", "/sub", "/gone"),
        Mount(9, "0:1", "/sub", "/nodir"),
    ]
    got = module.source_of(Mount(1, "0:1", "/sub/dir", "/mnt"), token, table_hidden)
    if got != ("", [("/gone/dir", table_hidden[0]), ("/nodir/dir", table_hidden[1])]):
        raise AssertionError(f"source_of missing gave {got!r}")
    other_token = object()
    fake_os = FakeOS({"/other/dir": other_token})
    fake_os.path = FakePathFS
    module.os = fake_os
    other_mount = Mount(10, "0:1", "/sub", "/other")
    got = module.source_of(Mount(1, "0:1", "/sub/dir", "/mnt"), token, [other_mount])
    if got != ("", [("/other/dir", other_mount)]):
        raise AssertionError(f"source_of different candidate gave {got!r}")
finally:
    module.os = REAL_OS

table_path = os.path.join(WORKSPACE, "mountinfo")
module.MOUNT_TABLE = table_path
if module.way_to("/a/b/c") != ["/", "/a", "/a/b", "/a/b/c"] or module.way_to("/") != ["/"]:
    raise AssertionError(f"way_to gave {module.way_to('/a/b/c')!r} and {module.way_to('/')!r}")
for folder, place, want in (("/", "/", True), ("/", "/a", True), ("/a", "/a", True), ("/a", "/a/b", True),
                            ("/a", "/ab", False), ("/a/b", "/a", False)):
    if module.is_at(folder, place) != want:
        raise AssertionError(f"is_at({folder!r}, {place!r}) is not {want}")

saved_table = module.mount_table
table_reads = []
complete = [Mount(1, "0:1", "/", "/"), Mount(2, "0:1", "/", "/a"), Mount(3, "0:1", "/", "/a/b")]
# The second read has the ID 3 for a new mount that lies elsewhere.
reads = [complete[:2], complete[:2] + [Mount(3, "0:1", "/", "/a/bc")], complete]
def fake_table():
    table_reads.append(len(table_reads))
    return reads[len(table_reads) - 1]
module.mount_table = fake_table
try:
    mounts, table = module.records_of([3, 1, 1], "/a/b/c")
    if [entry.id for entry in mounts] != [3, 1, 1] or table != complete or len(table_reads) != 3:
        raise AssertionError(f"records_of gave {[entry.id for entry in mounts]!r} after {len(table_reads)} reads")
    table_reads.clear()
    reads[2] = reads[1]
    expect_os_error("records_of incomplete", lambda: module.records_of([1, 3], "/a/b/c"),
                    f"{table_path} has no complete record of the mounts on the way to /a/b/c")
finally:
    module.mount_table = saved_table
if len(table_reads) != 3:
    raise AssertionError(f"records_of retried {len(table_reads)} times, want 3")

path = module.TrustedPath("storage.root_dir", "/x", True, module.owners_for("ars", 100, 200), 100)
guide = " (.docs/system_overview/configuration.md, \"Paths a service trusts\")"
def expect_fuse_refused(mount, want_user):
    want = (
        f"{mount.point}, on the way to CALLED, is a FUSE file system that user {want_user} runs: "
        f"that user decides what it shows, so name storage.root_dir on another file system{guide}"
    )
    expect_refusal(f"fuse {mount.type} {mount.options}", lambda: module.check_fuse(path, "CALLED", mount), want)
module.check_fuse(path, "CALLED", Mount(1, "0:1", "/", "/m", "ext4", "user_id=999"))
module.check_fuse(path, "CALLED", Mount(1, "0:1", "/", "/m", "fusectl", "user_id=999"))
module.check_fuse(path, "CALLED", Mount(1, "0:1", "/", "/m", "notfuse", "user_id=999"))
module.check_fuse(path, "CALLED", Mount(1, "0:1", "/", "/m", "fuse", "rw,user_id=0"))
module.check_fuse(path, "CALLED", Mount(1, "0:1", "/", "/m", "fuse.sshfs", "rw,user_id=100"))
expect_fuse_refused(Mount(1, "0:1", "/", "/m", "fuse", "rw,user_id=200,group_id=0"), 200)
expect_fuse_refused(Mount(1, "0:1", "/", "/m", "fuse", "user_id=200,rw"), 200)
expect_fuse_refused(Mount(1, "0:1", "/", "/m", "fuseblk", "rw,user_id=200"), 200)
for options in ("rw,group_id=0,max_user_id=0", "rw,max_user_id=200", "rw,user_id=200x", "rw,user_id=12345678901"):
    expect_os_error(f"fuse missing user {options}", lambda options=options: module.check_fuse(path, "CALLED", Mount(1, "0:1", "/", "/m", "fuse", options)),
                    f"{table_path} does not say which user runs the file system on /m")

# Mount 4 lies on 3 at the same place, and 3 on 2, and that one shows a folder.
stacked = [
    Mount(1, "0:1", "/", "/", parent=1),
    Mount(2, "0:1", "/theirs", "/m", parent=1),
    Mount(3, "0:2", "/", "/m", parent=2),
    Mount(4, "0:3", "/", "/m", parent=3),
]
two_mounts = "/m, on the way to CALLED, holds two mounts, one over the other, and the lower one shows /theirs of its file system: unmount one of them" + guide
for mount in stacked[2:]:
    expect_refusal(f"check_mount {mount.id}", lambda: module.check_mount(path, "CALLED", mount, stacked), two_mounts)
for mount in stacked[:2]:
    module.check_mount(path, "CALLED", mount, stacked)
module.check_mount(path, "CALLED", Mount(5, "0:4", "/", "/m/below", parent=4), stacked)
module.check_mount(path, "CALLED", Mount(1, "0:1", "/x", "/", parent=1), [Mount(1, "0:1", "/x", "/", parent=1)])
module.check_mount(path, "CALLED", Mount(1, "0:1", "/x", "/", parent=99), stacked)
expect_os_error("check_mount without what it was mounted on", lambda: module.check_mount(path, "CALLED", Mount(5, "0:4", "/", "/m", parent=99), stacked),
                f"{table_path} has no complete record of the mounts on the way to /m")
expect_refusal("check_mount over a file system of another user",
               lambda: module.check_mount(path, "CALLED", Mount(5, "0:4", "/", "/m", parent=6), [Mount(6, "0:5", "/", "/m", "fuse", "user_id=999", parent=1)]),
               "/m, on the way to CALLED, is a FUSE file system that user 999 runs: that user decides what it shows, so name storage.root_dir on another file system" + guide)

Sight = module.Sight
events = []
m1 = Mount(1, "0:1", "/", "/", "ext4")
m2 = Mount(2, "0:1", "/", "/x/y", "ext4")
m3 = Mount(3, "0:1", "/", "/x/y/z", "ext4")
replaced = ("records_of", "check_mount", "check_above", "check_hidden", "source_of", "look_along")
saved = {name: getattr(module, name) for name in replaced}
def fake_records_of(ids, value):
    events.append(("records_of", ids, value))
    return [m1, m2, m3], [m1]
def fake_check_mount(given_path, called, mount, table):
    events.append(("mount", called, mount.id, table == [m1], given_path is path))
def fake_check_above(given_path, called, value, seen, followed_set):
    events.append(("above", called, value, seen, sorted(followed_set), given_path is path))
def fake_check_hidden(given_path, called, source, shown_by, table, followed_set):
    events.append(("hidden", called, source, shown_by.id, table == [m1], given_path is path and followed_set is followed))
def fake_source(mount, here, table):
    events.append(("source", mount.id, here is shown[mount.id], table == [m1]))
    if mount.id == 1:
        return "/src", [("/ignored", m2)]
    return "", [("/hide1", m1), ("/hide2", m2)]
def fake_look_along(place):
    events.append(("look", place))
    if isinstance(found, Exception):
        raise found
    return found
module.records_of = fake_records_of
module.check_mount = fake_check_mount
module.check_above = fake_check_above
module.check_hidden = fake_check_hidden
module.source_of = fake_source
module.look_along = fake_look_along
mounted_from = "which storage.root_dir /x is mounted from on this host"
folder_here, folder_there = REAL_OS.stat("/"), REAL_OS.stat(WORKSPACE)
# Mount 1 holds / and /x, and what it shows is what stands at the first.
shown = {1: folder_here, 3: folder_there}
seen = [Sight("/", folder_here, 1), Sight("/x", folder_there, 1), Sight("/x/y", folder_there, 2), Sight("/x/y/z", folder_there, 3)]
first = [("records_of", [3, 2, 1, 1], "/x"), ("mount", "CALLED", 1, True, True), ("source", 1, True, True), ("look", "/src")]
try:
    found = [Sight("/", folder_there, 1), Sight("/src", folder_here, 1)]
    followed = {2}
    module.check_mounts(path, "CALLED", "/x", seen, followed)
    want_events = first + [
        ("above", f"/src, {mounted_from}", "/src", found, [1, 2], True),
        ("mount", "CALLED", 3, True, True),
        ("source", 3, True, True),
        ("hidden", f"/hide1, {mounted_from}", "/hide1", 1, True, True),
        ("hidden", f"/hide2, {mounted_from}", "/hide2", 2, True, True),
    ]
    if events != want_events or sorted(followed) != [1, 2, 3]:
        raise AssertionError(f"check_mounts events = {events!r}, want {want_events!r}; followed {sorted(followed)!r}")
    for found in ([Sight("/src", folder_there, 1)], FileNotFoundError(2, "gone"), NotADirectoryError(20, "gone")):
        events.clear()
        expect_refusal(f"check_mounts, source {found!r}", lambda: module.check_mounts(path, "CALLED", "/x", seen, {2}),
                       f"/src, {mounted_from}, was moved during the check: start the service again when nobody moves it" + guide)
        if events != first:
            raise AssertionError(f"check_mounts after its source was moved: {events!r}, want {first!r}")
    # Mount 1 was not there yet when the check looked at the root folder, so it
    # was first seen below its mount point. It counts also when it was followed.
    for followed in (set(), {1, 2, 3}):
        events.clear()
        expect_refusal("check_mounts, a mount that came during the check", lambda: module.check_mounts(path, "CALLED", "/x", seen[1:], followed),
                       "/, on the way to CALLED, was mounted during the check: start the service again" + guide)
        if [event[0] for event in events] != ["records_of"]:
            raise AssertionError(f"check_mounts, a mount that came during the check: {events!r}")
finally:
    for name, value in saved.items():
        setattr(module, name, value)

mount_events = []
def fake_check_mounts(given_path, called, value, seen, followed_set):
    mount_events.append((called, value, seen))
def seen_with(mode, mount):
    info = StatView(REAL_OS.stat("/"), {"st_mode": stat.S_IFDIR | mode, "st_uid": 0})
    # What stands at the value itself is not judged here.
    return [Sight("/", StatView(info, {"st_mode": stat.S_IFDIR | 0o755, "st_uid": 0}), 7), Sight("/x", info, 7), Sight("/x/y", None, mount)]
saved_check_mounts, saved_platform = module.check_mounts, sys.platform
module.check_mounts = fake_check_mounts
try:
    for sys.platform, mode, mount, want in (
        ("linux", 0o755, 8, ""),
        ("linux", 0o1755, 8, ""),
        ("linux", 0o1777, 7, ""),
        ("darwin", 0o755, 7, ""),
        ("linux", 0o1777, 8, "/x, above CALLED, is a folder that other users can write, and its sticky bit does not protect /x/y, which is mounted in it: name storage.root_dir elsewhere"),
        ("linux", 0o1775, 8, "/x, above CALLED, is a folder that other users can write, and its sticky bit does not protect /x/y, which is mounted in it: name storage.root_dir elsewhere"),
        ("linux", 0o777, 8, "/x, above CALLED, has mode 0777: remove its group and other write permission, or move storage.root_dir"),
        ("darwin", 0o777, 7, "/x, above CALLED, has mode 0777: remove its group and other write permission, or move storage.root_dir"),
    ):
        mount_events.clear()
        seen = seen_with(mode, mount)
        if want:
            expect_refusal(f"check_above, mode {mode:o}", lambda: module.check_above(path, "CALLED", "/x/y", seen, set()), want + guide)
        else:
            module.check_above(path, "CALLED", "/x/y", seen, set())
        if mount_events != ([("CALLED", "/x/y", seen)] if sys.platform == "linux" and not want else []):
            raise AssertionError(f"check_above, mode {mode:o} on {sys.platform}: mounts {mount_events!r}")
finally:
    sys.platform = saved_platform
    module.check_mounts = saved_check_mounts

class Seen:
    def __init__(self, mode, uid=0):
        self.st_mode, self.st_uid = mode, uid
PLAIN, LINK, FILE, OPEN, STICKY = stat.S_IFDIR | 0o755, stat.S_IFLNK | 0o777, stat.S_IFREG | 0o600, stat.S_IFDIR | 0o775, stat.S_IFDIR | 0o1777
# / holds /disk, and /disk/a/kept is the source. Mount 3 lies on /disk/a, mount
# 7 on the source, and mount 4, which user 999 runs, on /disk too.
root = Mount(1, "0:1", "/", "/", parent=1)
disk = Mount(2, "0:2", "/", "/disk", parent=1)
cover = Mount(3, "0:3", "/", "/disk/a", parent=2)
theirs = Mount(4, "0:4", "/", "/disk", "fuse", "user_id=999", parent=2)
# Mount 8 shows a folder of a file system on /disk/a that nothing else shows.
other = Mount(8, "0:8", "/theirs", "/disk/a", parent=2)
# Mount 5 lies on mount 6 at the same place, and that one shows a folder.
over = Mount(5, "0:5", "/", "/disk/a", parent=6)
under = Mount(6, "0:6", "/theirs", "/disk/a", parent=2)
at_source = Mount(7, "0:7", "/", "/disk/a/kept", parent=2)
source_mounts = [root, disk, cover, theirs, over, under, at_source, other]
def hidden_with(places, mounts=source_mounts, shown_by=disk):
    looked = []
    def seen(place):
        looked.append(place)
        if place not in places:
            raise FileNotFoundError(2, "No such file or directory", place)
        if isinstance(places[place], Exception):
            raise places[place]
        return places[place]
    followed, led = set(), []
    saved = module.look, module.mount_table, module.check_mounts
    def lead(given_path, called, value, seen, followed_set):
        if given_path is not path or (called, value) != ("CALLED", "/disk/a/kept") or followed_set is not followed:
            raise AssertionError(f"check_mounts got {given_path!r}, {called!r}, {value!r}, {followed_set!r}")
        led.append([(at.place, at.info, at.mount) for at in seen])
        saved[2](given_path, called, value, seen, followed_set)
    module.look, module.mount_table, module.check_mounts = seen, lambda: source_mounts, lead
    try:
        module.check_hidden(path, "CALLED", "/disk/a/kept", shown_by, mounts, followed)
        # Every mount on the way is held to the rule and followed.
        if led != [[(place, *places[place]) for place in looked if place in places]]:
            raise AssertionError(f"check_hidden followed {led!r} after {looked!r}")
        return "accepted", looked
    except (module.Refusal, OSError) as error:
        return str(error), looked
    finally:
        module.look, module.mount_table, module.check_mounts = saved
moved = "CALLED, is not there, and no other mount hides it: start the service again when nobody moves it" + guide
def no_place(folder):
    return f"{folder}, above CALLED, is a folder that other users can write, and its sticky bit does not protect the place of a source that another mount hides: name storage.root_dir elsewhere" + guide
way = ["/", "/disk", "/disk/a", "/disk/a/kept"]
there = {"/": (Seen(PLAIN), 1), "/disk": (Seen(PLAIN), 2), "/disk/a": (Seen(PLAIN), 2), "/disk/a/kept": (Seen(FILE), 2)}
def inside(mode, kept=None):
    """Mount 3 hides the folder above the source with one of this mode, which holds kept."""
    return {"/disk/a": (Seen(mode), 3), "/disk/a/kept": kept and (kept, 3)}
for name, change, want, steps in (
    ("nothing hides it", {}, moved, 4),
    ("nothing is there", {"/disk/a/kept": None}, moved, 4),
    ("a folder above it is gone", {"/disk/a": None}, moved, 3),
    ("another mount hides a folder above it", inside(PLAIN), "accepted", 4),
    ("another mount hides a folder above it and has something by its name", inside(PLAIN, Seen(FILE, 999)), "accepted", 4),
    ("another mount hides it", {"/disk/a/kept": (Seen(PLAIN, 999), 7)}, "accepted", 4),
    ("the folder that hides it is another user's", {"/disk/a": (Seen(PLAIN, 999), 3)},
     "/disk/a, above CALLED, belongs to user 999: give it to root or to user 100, the user ARS runs as or to user 200, who starts it" + guide, 4),
    ("the folder that hides it is one that its group can write", inside(OPEN),
     "/disk/a, above CALLED, has mode 0775: remove its group and other write permission, or move storage.root_dir" + guide, 4),
    ("nothing has its name in a folder with the sticky bit", inside(STICKY), no_place("/disk/a"), 4),
    ("another user's file has its name in a folder with the sticky bit", inside(STICKY, Seen(FILE, 999)), no_place("/disk/a"), 4),
    ("the service's file has its name in a folder with the sticky bit", inside(STICKY, Seen(FILE, 100)), "accepted", 4),
    ("a link has its name", inside(PLAIN, Seen(LINK)),
     "CALLED, is hidden by another mount, and a link has its name there: name storage.root_dir by a path with no link in it" + guide, 4),
    ("a file system of another user hides the mount that shows it", {"/disk": (Seen(PLAIN), 4), "/disk/a": None},
     "/disk, on the way to CALLED, is a FUSE file system that user 999 runs: that user decides what it shows, so name storage.root_dir on another file system" + guide, 3),
    ("a folder above it cannot be looked at", {"/disk/a": OSError(5, "Input/output error")}, "[Errno 5] Input/output error", 3),
    ("a file is above it", {"/disk/a": (Seen(FILE), 3), "/disk/a/kept": NotADirectoryError(20, "Not a directory")},
     "/disk/a, above CALLED, is not a folder: name storage.root_dir by a path of folders only" + guide, 4),
    ("a folder above it is a link", {"/disk/a": (Seen(LINK), 2)},
     "/disk/a, above CALLED, is a symbolic link: name storage.root_dir by a path with no link in it" + guide, 4),
    ("a folder above it is another user's", {"/disk/a": (Seen(PLAIN, 999), 2)},
     "/disk/a, above CALLED, belongs to user 999: give it to root or to user 100, the user ARS runs as or to user 200, who starts it" + guide, 4),
    ("a folder above the mount that shows it is one that others can write", {"/": (Seen(stat.S_IFDIR | 0o777), 1)},
     "/, above CALLED, has mode 0777: remove its group and other write permission, or move storage.root_dir" + guide, 4),
    ("another mount hides a folder above it, in a folder that others can write", {"/disk": (Seen(STICKY), 2), **inside(PLAIN)},
     "/disk, above CALLED, is a folder that other users can write, and its sticky bit does not protect /disk/a, which is mounted in it: name storage.root_dir elsewhere" + guide, 4),
    ("another mount hides a folder above it, over one that shows a folder", {"/disk/a": (Seen(PLAIN), 5), "/disk/a/kept": None},
     "/disk/a, on the way to CALLED, holds two mounts, one over the other, and the lower one shows /theirs of its file system: unmount one of them" + guide, 4),
    ("a mount of another folder hides a folder above it", {"/disk/a": (Seen(PLAIN), 8), "/disk/a/kept": None},
     "CALLED, is hidden by the mount on /disk/a, which shows /theirs of its file system: unmount one of them" + guide, 4),
    ("a mount that the table does not have", {"/disk/a": (Seen(PLAIN), 99), "/disk/a/kept": None},
     f"{table_path} has no complete record of the mounts on the way to /disk/a/kept", 4),
):
    got, looked = hidden_with({key: value for key, value in {**there, **change}.items() if value})
    if got != want or looked != way[:steps]:
        raise AssertionError(f"check_hidden, {name}: {got!r} after {looked!r}, want {want!r} after {way[:steps]!r}")
no_way = f"{table_path} has no complete record of the mounts on the way to /disk/a/kept"
got, _ = hidden_with(there, [disk])
if got != no_way:
    raise AssertionError(f"check_hidden without the parent mount: {got!r}")
hides_it = {key: value for key, value in {**there, **inside(PLAIN)}.items() if value}
for name, mounts, want in (
    ("with the mount that hides it", [root, disk, cover], "accepted"),
    ("without the mount that hides it", [root, disk], no_way),
    ("with another mount by the ID of the one that hides it", [root, disk, Mount(3, "0:3", "/", "/elsewhere", parent=1)], no_way),
):
    got, _ = hidden_with(hides_it, mounts)
    if got != want:
        raise AssertionError(f"check_hidden {name}: {got!r}, want {want!r}")
print("host check mount scenarios ok")
`
	runLocalStartRulesPythonOK(t, program, filepath.Join(repo, "scripts", "internal", "service_paths_host_check.py"), workspace)
	t.Run("mount point holding U+2028 stays one record", func(t *testing.T) {
		scenario := `
import contextlib
import importlib.util
import io
import json
import os
import sys

spec = importlib.util.spec_from_file_location("hostcheck", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
WORKSPACE = sys.argv[2]
EUID = os.geteuid()
folder = os.path.join(WORKSPACE, "mount\u2028name")
os.mkdir(folder, 0o700)
state = os.path.join(folder, "state")
os.mkdir(state, 0o700)
config = os.path.join(WORKSPACE, "es-mount-separator.json")
with open(config, "w", encoding="utf-8") as handle:
    json.dump({"state": {"dir": state}}, handle)
os.chmod(config, 0o600)
table = os.path.join(WORKSPACE, "mountinfo-separator")
records = (
    f"4242 1 0:2 / {folder} rw - ext4 /dev/root rw\n"
    "1 0 0:1 / / rw - ext4 /dev/root rw\n"
)
with open(table, "w", encoding="utf-8") as handle:
    handle.write(records)
saved_table = module.MOUNT_TABLE
saved_look = module.look
saved_platform = sys.platform

def fake_look(place):
    held_by = 4242 if place == folder or place.startswith(folder + os.sep) else 1
    return os.lstat(place), held_by

module.MOUNT_TABLE = table
module.look = fake_look
sys.platform = "linux"
out = io.StringIO()
err = io.StringIO()
try:
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = module.main(["es", config, str(EUID), str(EUID)])
finally:
    module.MOUNT_TABLE = saved_table
    module.look = saved_look
    sys.platform = saved_platform
if (code, out.getvalue(), err.getvalue()) != (0, "", ""):
    raise AssertionError(f"U+2028 mount point gave exit={code} out={out.getvalue()!r} err={err.getvalue()!r}")
`
		runLocalStartRulesPythonOK(t, scenario, filepath.Join(repo, "scripts", "internal", "service_paths_host_check.py"), workspace)
	})
}

const testLocalStartRulesRootsPrelude = `
import contextlib
import errno
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile

spec = importlib.util.spec_from_file_location("roots", sys.argv[1])
roots = importlib.util.module_from_spec(spec)
spec.loader.exec_module(roots)
REAL_OS = os
REAL_OPEN = open
WORKSPACE = sys.argv[2]
PROOF_ID = "fixture-proof"

class StatView:
    def __init__(self, original, overrides):
        self.original = original
        self.overrides = overrides
    def __getattr__(self, name):
        if name in self.overrides:
            return self.overrides[name]
        return getattr(self.original, name)

class Ops:
    def __init__(self):
        self.owners = {}
        self.created = []
        self.mkdir_calls = []
        self.open_flags = []
        self.mutations = []
        self.opened = []
        self.fail_mkdir = None
        self.fail_open = None
        self.after_mkdir = None
        self.after_open = None
        self.after_fchown = None
        self.after_fchmod = None
        self.before_stat = None
        self.after_fstat = None
        self.fstat_override = None
        self.stat_override = None
        self.open_override = None
        self.stat_counts = {}
        self.fstat_count = 0
    def mkdir(self, name, mode, *, dir_fd):
        self.mkdir_calls.append((name, mode))
        if name == self.fail_mkdir:
            raise OSError("injected mkdir refusal")
        REAL_OS.mkdir(name, mode, dir_fd=dir_fd)
        self.created.append(name)
        if self.after_mkdir is not None:
            self.after_mkdir(name)
    def open(self, name, flags, *, dir_fd):
        self.open_flags.append((name, flags))
        if name == self.fail_open:
            raise OSError("injected open refusal")
        if self.open_override is not None:
            self.open_override(name)
        fd = REAL_OS.open(name, flags, dir_fd=dir_fd)
        self.opened.append(fd)
        if self.after_open is not None:
            self.after_open(name)
        return fd
    def fchown(self, fd, uid, gid):
        info = REAL_OS.fstat(fd)
        self.mutations.append(("fchown", uid, gid, info.st_dev, info.st_ino))
        if self.after_fchown is not None:
            self.after_fchown(fd)
        self.owners[(info.st_dev, info.st_ino)] = (uid, gid)
    def fchmod(self, fd, mode):
        info = REAL_OS.fstat(fd)
        self.mutations.append(("fchmod", mode, info.st_dev, info.st_ino))
        REAL_OS.fchmod(fd, mode)
        if self.after_fchmod is not None:
            self.after_fchmod(self.created[-1])
    def fstat(self, fd):
        info = REAL_OS.fstat(fd)
        self.fstat_count += 1
        uid, gid = self.owners.get((info.st_dev, info.st_ino), (info.st_uid, info.st_gid))
        overrides = {"st_uid": uid, "st_gid": gid}
        if self.fstat_override is not None:
            extra = self.fstat_override(info, self.fstat_count)
            if extra:
                overrides.update(extra)
        if self.after_fstat is not None:
            self.after_fstat(fd, self.fstat_count)
        return StatView(info, overrides)
    def stat(self, name, *, dir_fd, follow_symlinks):
        if self.before_stat is not None:
            before = self.before_stat
            self.before_stat = None
            before(name)
        info = REAL_OS.stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        count = self.stat_counts.get(name, 0) + 1
        self.stat_counts[name] = count
        uid, gid = self.owners.get((info.st_dev, info.st_ino), (info.st_uid, info.st_gid))
        overrides = {"st_uid": uid, "st_gid": gid}
        if self.stat_override is not None:
            extra = self.stat_override(name, info, count)
            if extra:
                overrides.update(extra)
        return StatView(info, overrides)

class ProxyOS:
    def __init__(self):
        self.opened = []
        self.closed = []
        self.open_calls = []
        self.fstat_override = None
        self.stat_override = None
        self.write_override = None
        self.read_override = None
        self.after_fsync = None
    def __getattr__(self, name):
        return getattr(REAL_OS, name)
    def open(self, path, flags, *args, **kwargs):
        fd = REAL_OS.open(path, flags, *args, **kwargs)
        self.opened.append(fd)
        self.open_calls.append((path, flags))
        return fd
    def close(self, fd):
        self.closed.append(fd)
        return REAL_OS.close(fd)
    def fstat(self, fd):
        info = REAL_OS.fstat(fd)
        if self.fstat_override is not None:
            extra = self.fstat_override(info)
            if extra:
                return StatView(info, extra)
        return info
    def stat(self, name, *args, **kwargs):
        info = REAL_OS.stat(name, *args, **kwargs)
        if self.stat_override is not None:
            extra = self.stat_override(name, info)
            if extra:
                return StatView(info, extra)
        return info
    def write(self, fd, data):
        if self.write_override is not None:
            return self.write_override(fd, data)
        return REAL_OS.write(fd, data)
    def read(self, fd, count):
        if self.read_override is not None:
            return self.read_override(fd, count)
        return REAL_OS.read(fd, count)
    def fsync(self, fd):
        result = REAL_OS.fsync(fd)
        if self.after_fsync is not None:
            self.after_fsync(fd)
        return result

def fresh_proof(label):
    folder = tempfile.mkdtemp(prefix=label + "-", dir=WORKSPACE)
    proof = os.path.join(folder, "proof")
    os.mkdir(proof, 0o700)
    return proof

def write_config(proof, execution):
    path = os.path.join(proof, "es.json")
    data = json.dumps({"execution": execution}).encode("utf-8")
    with REAL_OPEN(path, "wb") as handle:
        handle.write(data)
    REAL_OS.chmod(path, 0o600)
    return path

def expect_refusal(name, action, contains=""):
    try:
        action()
    except roots.Refusal as error:
        if contains and contains not in str(error):
            raise AssertionError(f"{name}: refusal {str(error)!r} lacks {contains!r}") from error
        return
    except Exception as error:
        raise AssertionError(f"{name}: got {type(error).__name__}: {error}, want Refusal") from error
    raise AssertionError(f"{name}: accepted, want Refusal")

def expect_ok(name, action):
    try:
        return action()
    except Exception as error:
        raise AssertionError(f"{name}: refused with {type(error).__name__}: {error}") from error

def expect_os_error(name, action, kind, contains=""):
    try:
        action()
    except kind as error:
        if contains and contains not in str(error):
            raise AssertionError(f"{name}: error {str(error)!r} lacks {contains!r}") from error
        return
    except Exception as error:
        raise AssertionError(f"{name}: got {type(error).__name__}: {error}, want {kind.__name__}") from error
    raise AssertionError(f"{name}: accepted, want {kind.__name__}")

def expect_fds_closed(name, fds):
    for fd in fds:
        try:
            REAL_OS.fstat(fd)
        except OSError as error:
            if error.errno == errno.EBADF:
                continue
            raise AssertionError(f"{name}: fstat({fd}) gave {error!r}") from error
        raise AssertionError(f"{name}: descriptor {fd} is still open")
`

func runLocalStartRulesRootsPythonOK(t *testing.T, repo, workspace, body string) string {
	t.Helper()
	program := testLocalStartRulesRootsPrelude + body
	return runLocalStartRulesPythonOK(t, program, filepath.Join(repo, "scripts", "internal", "supported_local_execution_roots.py"), workspace)
}

// TestLocalStartRulesRootHelperPathRules holds clean_proof_path, preflight_path
// and open_chain: path form and source tree exclusions, proof_id boundaries,
// no adoption of an existing target or parent link, descriptor flags and
// closing, and a folder exchanged between its stat and its open.
func TestLocalStartRulesRootHelperPathRules(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := `
proof = fresh_proof("path")
alias = os.path.join(os.path.dirname(proof), "alias")
os.symlink(proof, alias)
valid = os.path.join(proof, "fresh")
roots.clean_proof_path(valid, PROOF_ID)
roots.preflight_path(valid, PROOF_ID)
if REAL_OS.path.lexists(valid):
    raise AssertionError("preflight created its target")
source_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(roots.__file__))))
source_checks = [
    ("source root", source_root),
    ("below source root", source_root + "/fixtures"),
    ("above source root", os.path.dirname(source_root)),
]
for label, path in source_checks:
    expect_refusal("clean_proof_path " + label, lambda path=path: roots.clean_proof_path(path, PROOF_ID))
roots.clean_proof_path(source_root + "-sibling", PROOF_ID)
for label, path in (
    ("empty", ""),
    ("relative", "relative/path"),
    ("root", "/"),
    ("dot dot", "/a/../b"),
    ("trailing slash", proof + "/"),
    ("doubled slash", proof + "//child"),
    ("leading doubled slash", "//server/path"),
    ("relative existing name", "usr"),
    ("NUL", "/tmp/a\x00b"),
    ("one component", "/foo"),
):
    expect_refusal("clean_proof_path " + label, lambda path=path: roots.clean_proof_path(path, PROOF_ID))
for label, value in (
    ("empty", ""),
    ("slash", "a/b"),
    ("space", "a b"),
    ("dot", "a.b"),
    ("eighty one", "a" * 81),
    ("non ASCII", "\u00e9"),
    ("newline", "abc\n"),
):
    expect_refusal("clean_proof_path proof id " + label, lambda value=value: roots.clean_proof_path(valid, value))
roots.clean_proof_path(valid, "a" * 80)
roots.clean_proof_path(valid, "a-_0")
for label, value in (("path number", 5), ("path list", []), ("id number", 5), ("id list", [])):
    path_value = value if label.startswith("path") else valid
    id_value = value if label.startswith("id") else PROOF_ID
    expect_refusal("clean_proof_path type " + label, lambda path_value=path_value, id_value=id_value: roots.clean_proof_path(path_value, id_value))

for label, make in (
    ("directory", lambda path: os.mkdir(path, 0o700)),
    ("file", lambda path: REAL_OPEN(path, "wb").write(b"sentinel\n")),
    ("symlink", lambda path: os.symlink("elsewhere", path)),
    ("broken symlink", lambda path: os.symlink("missing-target", path)),
):
    target = os.path.join(proof, "existing-" + label.replace(" ", "-"))
    make(target)
    before = REAL_OS.lstat(target)
    expect_refusal("preflight existing " + label, lambda target=target: roots.preflight_path(target, PROOF_ID))
    after = REAL_OS.lstat(target)
    if (before.st_dev, before.st_ino, before.st_mode) != (after.st_dev, after.st_ino, after.st_mode):
        raise AssertionError(f"preflight changed existing {label}")
expect_refusal("preflight missing parent", lambda: roots.preflight_path(os.path.join(proof, "absent", "child"), PROOF_ID))
expect_refusal("preflight parent symlink", lambda: roots.preflight_path(os.path.join(alias, "child"), PROOF_ID))
file_parent = os.path.join(proof, "a-file")
with REAL_OPEN(file_parent, "wb") as handle:
    handle.write(b"x")
expect_refusal("preflight parent file", lambda: roots.preflight_path(os.path.join(file_parent, "child"), PROOF_ID))

class RecorderOS:
    def __init__(self):
        self.opened = []
    def __getattr__(self, name):
        return getattr(REAL_OS, name)
    def open(self, path, flags, *args, **kwargs):
        fd = REAL_OS.open(path, flags, *args, **kwargs)
        self.opened.append((fd, flags))
        return fd

recorder = RecorderOS()
roots.os = recorder
try:
    chain = roots.open_chain(proof)
finally:
    roots.os = REAL_OS
expected_flags = REAL_OS.O_RDONLY | REAL_OS.O_DIRECTORY | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC
if not recorder.opened:
    raise AssertionError("open_chain opened nothing")
for fd, flags in recorder.opened:
    if flags != expected_flags:
        raise AssertionError(f"open_chain opened {fd} with {flags:o}, want {expected_flags:o}")
if len(chain) < 2:
    raise AssertionError(f"open_chain chain = {chain!r}")
root_entry = chain[0]
if root_entry[1] is not None or root_entry[2] is not None:
    raise AssertionError(f"root chain entry = {root_entry!r}")
if root_entry[3] != roots.identity(REAL_OS.fstat(root_entry[0])):
    raise AssertionError("root chain identity differs from fstat")
components = proof.split("/")[1:]
if len(chain) != len(components) + 1:
    raise AssertionError(f"open_chain chain length {len(chain)}, want {len(components) + 1}")
for index, component_name in enumerate(components, 1):
    fd, parent_fd, component, expected = chain[index]
    if parent_fd != chain[index - 1][0] or component != component_name:
        raise AssertionError(f"chain entry {index} = {(parent_fd, component)!r}")
    if expected != roots.identity(REAL_OS.fstat(fd)):
        raise AssertionError(f"chain entry {index} identity differs from fstat")
roots.close_chain(chain)
expect_fds_closed("open_chain success", [fd for fd, _ in recorder.opened])

stability = fresh_proof("stability")
chain = roots.open_chain(stability)
proxy = ProxyOS()
proxy.fstat_override = lambda info: {"st_uid": info.st_uid + 1}
roots.os = proxy
try:
    expect_refusal("assert_chain_stable fd differs", lambda: roots.assert_chain_stable(chain))
finally:
    roots.os = REAL_OS
proxy = ProxyOS()
proxy.stat_override = lambda name, info: {"st_uid": info.st_uid + 1}
roots.os = proxy
try:
    expect_refusal("assert_chain_stable named differs", lambda: roots.assert_chain_stable(chain))
finally:
    roots.os = REAL_OS
roots.close_chain(chain)

link_proof = fresh_proof("stability-link")
chain = roots.open_chain(link_proof)
moved_link = link_proof + "-moved"
REAL_OS.rename(link_proof, moved_link)
os.symlink(moved_link, link_proof)
expect_refusal("assert_chain_stable path replaced by symlink", lambda: roots.assert_chain_stable(chain))
roots.close_chain(chain)

recorder = RecorderOS()
roots.os = recorder
preflight_target = os.path.join(proof, "fresh-preflight")
try:
    roots.preflight_path(preflight_target, PROOF_ID)
finally:
    roots.os = REAL_OS
expect_fds_closed("preflight success", [fd for fd, _ in recorder.opened])
if REAL_OS.path.lexists(preflight_target):
    raise AssertionError("preflight created its target")

class DeniedStatOS:
    def __getattr__(self, name):
        return getattr(REAL_OS, name)
    def stat(self, name, *args, **kwargs):
        raise PermissionError(13, "Permission denied", name)
denied_proof = fresh_proof("absent-denied")
denied_fd = REAL_OS.open(denied_proof, roots.DIR_FLAGS)
roots.os = DeniedStatOS()
try:
    expect_os_error("absent permission error", lambda: roots.absent(denied_fd, "child"), PermissionError)
finally:
    roots.os = REAL_OS
    REAL_OS.close(denied_fd)

exchange_parent = fresh_proof("preflight-exchange")
exchange_target = os.path.join(exchange_parent, "target-new")
exchange_moved = exchange_parent + "-moved"
preflight_exchanged = []
class ExchangePreflightOS(ProxyOS):
    def stat(self, name, *args, **kwargs):
        if name == "target-new" and not preflight_exchanged:
            preflight_exchanged.append(True)
            REAL_OS.rename(exchange_parent, exchange_moved)
            REAL_OS.mkdir(exchange_parent, 0o700)
            raise FileNotFoundError(2, "No such file or directory", name)
        return ProxyOS.stat(self, name, *args, **kwargs)
roots.os = ExchangePreflightOS()
try:
    expect_refusal("preflight parent exchanged", lambda: roots.preflight_path(exchange_target, PROOF_ID))
finally:
    roots.os = REAL_OS
if not preflight_exchanged:
    raise AssertionError("preflight exchange hook did not run")
if os.listdir(exchange_parent) != []:
    raise AssertionError(f"preflight wrote into replacement parent: {os.listdir(exchange_parent)!r}")

recorder = RecorderOS()
roots.os = recorder
try:
    expect_refusal("open_chain missing component", lambda: roots.open_chain(os.path.join(proof, "absent", "child")))
finally:
    roots.os = REAL_OS
expect_fds_closed("open_chain missing component", [fd for fd, _ in recorder.opened])

for label, path in (
    ("root", "/"),
    ("relative", "relative/path"),
    ("dot dot", "/a/../b"),
    ("doubled slash", "//server/path"),
):
    expect_refusal("open_chain " + label, lambda path=path: roots.open_chain(path))
expect_refusal("open_chain symlink component", lambda: roots.open_chain(os.path.join(alias, "child")))
expect_refusal("open_chain file path", lambda: roots.open_chain(file_parent))
expect_refusal("open_chain file component", lambda: roots.open_chain(os.path.join(file_parent, "child")))
expect_refusal("open_chain relative existing directory", lambda: roots.open_chain("usr"))

exchange_proof = fresh_proof("exchange")
exchange_base = os.path.basename(exchange_proof)
class ExchangeOS:
    def __init__(self):
        self.done = False
        self.opened = []
    def __getattr__(self, name):
        return getattr(REAL_OS, name)
    def open(self, path, flags, *args, **kwargs):
        if path == exchange_base and not self.done:
            self.done = True
            directory = kwargs["dir_fd"]
            REAL_OS.rename(path, path + "-moved", src_dir_fd=directory, dst_dir_fd=directory)
            REAL_OS.mkdir(path, 0o700, dir_fd=directory)
        fd = REAL_OS.open(path, flags, *args, **kwargs)
        self.opened.append(fd)
        return fd
exchange_os = ExchangeOS()
roots.os = exchange_os
try:
    expect_refusal("open_chain exchanged component", lambda: roots.open_chain(exchange_proof))
finally:
    roots.os = REAL_OS
expect_fds_closed("open_chain exchanged component", exchange_os.opened)
if not exchange_os.done:
    raise AssertionError("open_chain exchange hook did not run")
print("root helper path scenarios ok")
`
	runLocalStartRulesRootsPythonOK(t, repo, workspace, body)
}

// TestLocalStartRulesRootHelperBindRules holds bind_fresh_proof: the exact
// marker bytes, schema, mode and binding, its refusal when any binding entry
// or a root-owned condition fails without adoption, each marker stat field
// alone, a short write, the visible marker exchanged, a folder exchanged
// before the final stability check, marker mode under a restrictive umask, and
// every descriptor closed.
func TestLocalStartRulesRootHelperBindRules(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := `
if roots.MARKER != ".supported-local-es-root-binding-v1":
    raise AssertionError(f"MARKER = {roots.MARKER!r}")
proof = fresh_proof("bind-ok")
proxy = ProxyOS()
roots.os = proxy
old_umask = REAL_OS.umask(0o777)
try:
    binding = expect_ok("bind fresh proof", lambda: roots.bind_fresh_proof(proof, PROOF_ID))
finally:
    REAL_OS.umask(old_umask)
    roots.os = REAL_OS
expect_fds_closed("bind fresh proof", proxy.opened)
expected_marker_flags = REAL_OS.O_WRONLY | REAL_OS.O_CREAT | REAL_OS.O_EXCL | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC
marker_opens = [call for call in proxy.open_calls if call[0] == roots.MARKER]
if marker_opens != [(roots.MARKER, expected_marker_flags)]:
    raise AssertionError(f"marker opens = {marker_opens!r}")
root_info = REAL_OS.lstat(proof)
marker_path = os.path.join(proof, roots.MARKER)
marker_info = REAL_OS.lstat(marker_path)
if not stat.S_ISREG(marker_info.st_mode):
    raise AssertionError("the marker is not a regular file")
if marker_info.st_nlink != 1:
    raise AssertionError(f"marker links = {marker_info.st_nlink}, want 1")
if marker_info.st_uid != root_info.st_uid or marker_info.st_gid != root_info.st_gid:
    raise AssertionError("marker owner differs from the proof folder owner")
if marker_info.st_dev != root_info.st_dev:
    raise AssertionError("marker device differs from the proof folder device")
if stat.S_IMODE(marker_info.st_mode) != 0o600:
    raise AssertionError(f"marker mode = {stat.S_IMODE(marker_info.st_mode):04o}, want 0600")
if binding != f"{root_info.st_dev}:{root_info.st_ino}:{marker_info.st_ino}":
    raise AssertionError(f"binding = {binding!r}")
with REAL_OPEN(marker_path, "rb") as handle:
    marker_data = handle.read()
expected_marker = (
    '{"device":%d,"inode":%d,"proof_id":"%s","schema":"supported-local-es-root-binding-v1"}\n'
    % (root_info.st_dev, root_info.st_ino, PROOF_ID)
).encode("ascii")
if marker_data != expected_marker:
    raise AssertionError(f"marker bytes = {marker_data!r}, want {expected_marker!r}")
expected_from_fields = (
    '{"device":123,"inode":456,"proof_id":"fixture-proof",'
    '"schema":"supported-local-es-root-binding-v1"}\n'
).encode("ascii")
got_from_fields = roots.marker_bytes(PROOF_ID, StatView(root_info, {"st_dev": 123, "st_ino": 456}))
if got_from_fields != expected_from_fields:
    raise AssertionError(f"marker_bytes fields = {got_from_fields!r}")
if os.listdir(proof) != [roots.MARKER]:
    raise AssertionError(f"proof holds {os.listdir(proof)!r}")

proof = fresh_proof("bind-bad-id")
expect_refusal("bind invalid proof id", lambda: roots.bind_fresh_proof(proof, "bad id"))
if os.listdir(proof) != []:
    raise AssertionError(f"bind invalid proof id created {os.listdir(proof)!r}")

proof = fresh_proof("bind-marker-race")
race_marker = os.path.join(proof, roots.MARKER)
with REAL_OPEN(race_marker, "wb") as handle:
    handle.write(b"sentinel\n")
REAL_OS.chmod(race_marker, 0o600)
class RaceBindOS(ProxyOS):
    def stat(self, name, *args, **kwargs):
        if name == roots.MARKER:
            raise FileNotFoundError(2, "No such file or directory", name)
        return ProxyOS.stat(self, name, *args, **kwargs)
proxy = RaceBindOS()
roots.os = proxy
try:
    expect_refusal("bind marker appeared before open", lambda: roots.bind_fresh_proof(proof, PROOF_ID))
finally:
    roots.os = REAL_OS
expect_fds_closed("bind marker appeared before open", proxy.opened)
with REAL_OPEN(race_marker, "rb") as handle:
    if handle.read() != b"sentinel\n":
        raise AssertionError("bind changed a marker that appeared before its open")

for name in (roots.MARKER, "es-staging", "es-results"):
    for kind in ("directory", "file", "symlink"):
        label = f"bind existing {name} {kind}"
        proof = fresh_proof("bind-existing")
        entry = os.path.join(proof, name)
        if kind == "directory":
            os.mkdir(entry, 0o700)
            sentinel = os.path.join(entry, "sentinel")
            with REAL_OPEN(sentinel, "wb") as handle:
                handle.write(b"keep\n")
        elif kind == "file":
            with REAL_OPEN(entry, "wb") as handle:
                handle.write(b"keep\n")
            REAL_OS.chmod(entry, 0o600)
        else:
            os.symlink("other-target", entry)
        proxy = ProxyOS()
        roots.os = proxy
        try:
            expect_refusal(label, lambda proof=proof: roots.bind_fresh_proof(proof, PROOF_ID))
        finally:
            roots.os = REAL_OS
        expect_fds_closed(label, proxy.opened)
        if os.listdir(proof) != [name]:
            raise AssertionError(f"{label}: proof holds {os.listdir(proof)!r}")
        if kind == "directory":
            with REAL_OPEN(os.path.join(entry, "sentinel"), "rb") as handle:
                if handle.read() != b"keep\n":
                    raise AssertionError(f"{label}: sentinel changed")
        elif kind == "file":
            with REAL_OPEN(entry, "rb") as handle:
                if handle.read() != b"keep\n":
                    raise AssertionError(f"{label}: file changed")
        else:
            if os.readlink(entry) != "other-target":
                raise AssertionError(f"{label}: symlink changed")

def bind_refuses_with(name, configure, marker_must_be_absent=False):
    proof = fresh_proof(name)
    proxy = ProxyOS()
    configure(proxy)
    roots.os = proxy
    try:
        expect_refusal(name, lambda: roots.bind_fresh_proof(proof, PROOF_ID))
    finally:
        roots.os = REAL_OS
    expect_fds_closed(name + " descriptors", proxy.opened)
    marker = os.path.join(proof, roots.MARKER)
    if marker_must_be_absent and REAL_OS.path.lexists(marker):
        raise AssertionError(f"{name}: marker was created before refusal")
    return proof, proxy

def dir_uid_override(proxy):
    proxy.fstat_override = lambda info: {"st_uid": info.st_uid + 1} if stat.S_ISDIR(info.st_mode) else None
    proxy.stat_override = lambda name, info: {"st_uid": info.st_uid + 1} if stat.S_ISDIR(info.st_mode) else None
bind_refuses_with("bind root owner differs", dir_uid_override, marker_must_be_absent=True)

def dir_gid_override(proxy):
    proxy.fstat_override = lambda info: {"st_gid": info.st_gid + 1} if stat.S_ISDIR(info.st_mode) else None
    proxy.stat_override = lambda name, info: {"st_gid": info.st_gid + 1} if stat.S_ISDIR(info.st_mode) else None
bind_refuses_with("bind root group differs", dir_gid_override)

def marker_policy(factory):
    def fstat(info):
        if stat.S_ISREG(info.st_mode):
            return factory(info)
        return None
    def statf(name, info):
        if name == roots.MARKER:
            return factory(info)
        return None
    return fstat, statf

for label, factory in (
    ("marker not regular", lambda info: {"st_mode": stat.S_IFIFO | 0o600}),
    ("marker links", lambda info: {"st_nlink": 2}),
    ("marker user", lambda info: {"st_uid": info.st_uid + 1}),
    ("marker group", lambda info: {"st_gid": info.st_gid + 1}),
    ("marker mode", lambda info: {"st_mode": stat.S_IFREG | 0o644}),
    ("marker device", lambda info: {"st_dev": info.st_dev + 1}),
):
    def configure(proxy, factory=factory):
        proxy.fstat_override, proxy.stat_override = marker_policy(factory)
    bind_refuses_with("bind " + label, configure)

def short_write(proxy):
    def write(fd, data):
        return REAL_OS.write(fd, data[:-1])
    proxy.write_override = write
bind_refuses_with("bind short marker write", short_write)

def visible_inode_differs(proxy):
    proxy.stat_override = lambda name, info: {"st_ino": info.st_ino + 1} if name == roots.MARKER else None
bind_refuses_with("bind visible marker differs", visible_inode_differs)

proof = fresh_proof("bind-visible-link")
link_marker_path = os.path.join(proof, roots.MARKER)
link_marker_other = os.path.join(proof, "other-marker")
proxy = ProxyOS()
def link_marker_after_fsync(fd):
    REAL_OS.rename(link_marker_path, link_marker_other)
    os.symlink("other-marker", link_marker_path)
proxy.after_fsync = link_marker_after_fsync
roots.os = proxy
try:
    expect_refusal("bind visible marker stat without nofollow", lambda: roots.bind_fresh_proof(proof, PROOF_ID))
finally:
    roots.os = REAL_OS
expect_fds_closed("bind visible marker link", proxy.opened)

proof = fresh_proof("bind-exchange")
moved = proof + "-moved"
proxy = ProxyOS()
def exchange_on_fsync(fd):
    REAL_OS.rename(proof, moved)
    REAL_OS.mkdir(proof, 0o700)
proxy.after_fsync = exchange_on_fsync
roots.os = proxy
try:
    expect_refusal("bind exchanged proof folder", lambda: roots.bind_fresh_proof(proof, PROOF_ID))
finally:
    roots.os = REAL_OS
expect_fds_closed("bind exchanged proof folder", proxy.opened)
if os.listdir(proof) != []:
    raise AssertionError(f"bind wrote into the replacement proof: {os.listdir(proof)!r}")
if os.listdir(moved) != [roots.MARKER]:
    raise AssertionError(f"bind did not write the marker into the old proof: {os.listdir(moved)!r}")
print("root helper bind scenarios ok")
`
	runLocalStartRulesRootsPythonOK(t, repo, workspace, body)
}

// TestLocalStartRulesRootHelperMarkerAndProfileRules holds read_marker,
// read_config and check_profile: valid marker and binding, every marker field
// and signature check, missing or linked markers, config form, regular file
// and link rules, the 1 MiB boundary, short and extra reads, exchange during
// the read, execution root validation, marker drift, and the final stability
// check.
func TestLocalStartRulesRootHelperMarkerAndProfileRules(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := `
proof = fresh_proof("read-marker")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
chain = roots.open_chain(proof)
root_fd = chain[-1][0]
root_stat = REAL_OS.fstat(root_fd)
proxy = ProxyOS()
roots.os = proxy
try:
    roots.read_marker(root_fd, PROOF_ID, root_stat)
    roots.read_marker(root_fd, PROOF_ID, root_stat, binding)
finally:
    roots.os = REAL_OS
expect_fds_closed("read_marker accepted", proxy.opened)
expected_marker_flags = REAL_OS.O_RDONLY | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC
if proxy.open_calls != [(roots.MARKER, expected_marker_flags), (roots.MARKER, expected_marker_flags)]:
    raise AssertionError(f"read_marker opened {proxy.open_calls!r}")
expect_refusal("read_marker wrong proof id", lambda: roots.read_marker(root_fd, "other-proof", root_stat))
marker_parts = binding.split(":")
wrong_bindings = [
    "0:0:0",
    "",
    f"{int(marker_parts[0]) + 1}:{marker_parts[1]}:{marker_parts[2]}",
    f"{marker_parts[0]}:{int(marker_parts[1]) + 1}:{marker_parts[2]}",
    f"{marker_parts[0]}:{marker_parts[1]}:{int(marker_parts[2]) + 1}",
]
for wrong in wrong_bindings:
    expect_refusal("read_marker wrong binding " + wrong, lambda wrong=wrong: roots.read_marker(root_fd, PROOF_ID, root_stat, wrong))

def marker_read_refusal(name, configure, expect_kind=None):
    proof = fresh_proof(name)
    binding = roots.bind_fresh_proof(proof, PROOF_ID)
    chain = roots.open_chain(proof)
    root_fd = chain[-1][0]
    root_stat = REAL_OS.fstat(root_fd)
    proxy = ProxyOS()
    configure(proxy)
    roots.os = proxy
    try:
        if expect_kind is None:
            expect_refusal(name, lambda: roots.read_marker(root_fd, PROOF_ID, root_stat, binding))
        else:
            expect_os_error(name, lambda: roots.read_marker(root_fd, PROOF_ID, root_stat, binding), expect_kind)
    finally:
        roots.os = REAL_OS
        roots.close_chain(chain)
    expect_fds_closed(name + " descriptors", proxy.opened)

def marker_policy(factory):
    def fstat(info):
        if stat.S_ISREG(info.st_mode):
            return factory(info)
        return None
    def statf(name, info):
        if name == roots.MARKER:
            return factory(info)
        return None
    return fstat, statf

for label, factory in (
    ("marker type", lambda info: {"st_mode": stat.S_IFIFO | 0o600}),
    ("marker links", lambda info: {"st_nlink": 2}),
    ("marker user", lambda info: {"st_uid": info.st_uid + 1}),
    ("marker group", lambda info: {"st_gid": info.st_gid + 1}),
    ("marker mode", lambda info: {"st_mode": stat.S_IFREG | 0o644}),
    ("marker device", lambda info: {"st_dev": info.st_dev + 1}),
):
    def configure(proxy, factory=factory):
        proxy.fstat_override, proxy.stat_override = marker_policy(factory)
    marker_read_refusal("read " + label, configure)

def after_fstat_changed(proxy):
    calls = []
    def factory(info):
        calls.append(info)
        if len(calls) == 2:
            return {"st_mtime_ns": info.st_mtime_ns + 1}
        return None
    proxy.fstat_override = lambda info: factory(info) if stat.S_ISREG(info.st_mode) else None
marker_read_refusal("read marker changed after read", after_fstat_changed)

def visible_changed(proxy):
    proxy.stat_override = lambda name, info: {"st_ctime_ns": info.st_ctime_ns + 1} if name == roots.MARKER else None
marker_read_refusal("read marker visible changed", visible_changed)

proof = fresh_proof("read-marker-visible-link")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
chain = roots.open_chain(proof)
root_fd = chain[-1][0]
root_stat = REAL_OS.fstat(root_fd)
marker_path = os.path.join(proof, roots.MARKER)
marker_other = os.path.join(proof, "other-marker")
marker_moved = []
class VisibleLinkOS(ProxyOS):
    def open(self, path, flags, *args, **kwargs):
        fd = REAL_OS.open(path, flags, *args, **kwargs)
        self.opened.append(fd)
        self.open_calls.append((path, flags))
        if path == roots.MARKER and not marker_moved:
            marker_moved.append(True)
            REAL_OS.rename(marker_path, marker_other)
            os.symlink("other-marker", marker_path)
        return fd
proxy = VisibleLinkOS()
roots.os = proxy
try:
    expect_refusal("read marker visible stat without nofollow",
                   lambda: roots.read_marker(root_fd, PROOF_ID, root_stat, binding))
finally:
    roots.os = REAL_OS
    roots.close_chain(chain)
if not marker_moved:
    raise AssertionError("marker visible link hook did not run")
expect_fds_closed("read marker visible link", proxy.opened)

def short_read(proxy):
    def read(fd, count):
        return REAL_OS.read(fd, count)[:-1]
    proxy.read_override = read
marker_read_refusal("read marker short read", short_read)

def marker_extra_byte(proxy):
    def read(fd, count):
        data = REAL_OS.read(fd, count)
        if data and count > len(data):
            return data + b" "
        return data
    proxy.read_override = read
marker_read_refusal("read marker reads one extra byte", marker_extra_byte)

proof = fresh_proof("read-marker-trailing-byte-trimmed")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
marker = os.path.join(proof, roots.MARKER)
with REAL_OPEN(marker, "ab") as handle:
    handle.write(b"x")
REAL_OS.chmod(marker, 0o600)
chain = roots.open_chain(proof)
root_fd = chain[-1][0]
root_stat = REAL_OS.fstat(root_fd)
proxy = ProxyOS()
def trim_last_byte(fd, count):
    return REAL_OS.read(fd, count)[:-1]
proxy.read_override = trim_last_byte
roots.os = proxy
try:
    expect_refusal("read marker length differs from bytes read",
                   lambda: roots.read_marker(root_fd, PROOF_ID, root_stat, binding))
finally:
    roots.os = REAL_OS
    roots.close_chain(chain)
expect_fds_closed("read marker length differs from bytes read", proxy.opened)

def write_same_size_changed(path):
    with REAL_OPEN(path, "rb") as handle:
        data = handle.read()
    changed = b"x" + data[1:]
    with REAL_OPEN(path, "wb") as handle:
        handle.write(changed)
    REAL_OS.chmod(path, 0o600)

for label, action in (
    ("marker size zero", lambda path: REAL_OS.truncate(path, 0)),
    ("marker size over limit", lambda path: REAL_OS.truncate(path, 257)),
    ("marker content changed", lambda path: write_same_size_changed(path)),
):
    proof = fresh_proof("read-behavior-" + label.replace(" ", "-"))
    roots.bind_fresh_proof(proof, PROOF_ID)
    marker = os.path.join(proof, roots.MARKER)
    action(marker)
    chain = roots.open_chain(proof)
    root_fd = chain[-1][0]
    root_stat = REAL_OS.fstat(root_fd)
    expect_refusal("read " + label, lambda: roots.read_marker(root_fd, PROOF_ID, root_stat))
    roots.close_chain(chain)

proof = fresh_proof("read-missing-marker")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
chain = roots.open_chain(proof)
root_fd = chain[-1][0]
root_stat = REAL_OS.fstat(root_fd)
REAL_OS.unlink(os.path.join(proof, roots.MARKER))
expect_os_error("read_marker missing", lambda: roots.read_marker(root_fd, PROOF_ID, root_stat), FileNotFoundError)
roots.close_chain(chain)

proof = fresh_proof("read-linked-marker")
roots.bind_fresh_proof(proof, PROOF_ID)
marker = os.path.join(proof, roots.MARKER)
moved_marker = os.path.join(proof, "other-marker")
REAL_OS.rename(marker, moved_marker)
os.symlink(moved_marker, marker)
chain = roots.open_chain(proof)
root_fd = chain[-1][0]
root_stat = REAL_OS.fstat(root_fd)
expect_os_error("read_marker linked", lambda: roots.read_marker(root_fd, PROOF_ID, root_stat), OSError)
roots.close_chain(chain)

def config_setup(label, data):
    proof = fresh_proof(label)
    path = os.path.join(proof, "es.json")
    with REAL_OPEN(path, "wb") as handle:
        handle.write(data)
    REAL_OS.chmod(path, 0o600)
    return proof, path

def open_chain_of(proof):
    chain = roots.open_chain(proof)
    return chain, chain[-1][0]

proof, config_path = config_setup("read-config-ok", b'{"x":1}\n')
chain, root_fd = open_chain_of(proof)
proxy = ProxyOS()
roots.os = proxy
try:
    config_value = roots.read_config(root_fd)
finally:
    roots.os = REAL_OS
roots.close_chain(chain)
if config_value != {"x": 1}:
    raise AssertionError(f"read_config returned {config_value!r}")
expect_fds_closed("read_config accepted", proxy.opened)
expected_config_flags = REAL_OS.O_RDONLY | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC
if proxy.open_calls != [("es.json", expected_config_flags)]:
    raise AssertionError(f"read_config opened {proxy.open_calls!r}")

proof, config_path = config_setup("read-config-json", b"not json\n")
chain, root_fd = open_chain_of(proof)
expect_os_error("read_config malformed", lambda: roots.read_config(root_fd), ValueError)
roots.close_chain(chain)

proof, config_path = config_setup("read-config-utf8", b'{"x":"\xff"}\n')
chain, root_fd = open_chain_of(proof)
expect_os_error("read_config invalid utf8", lambda: roots.read_config(root_fd), UnicodeError)
roots.close_chain(chain)

proof = fresh_proof("read-config-link")
target = os.path.join(proof, "target.json")
with REAL_OPEN(target, "wb") as handle:
    handle.write(b'{"x":1}\n')
REAL_OS.chmod(target, 0o600)
os.symlink(target, os.path.join(proof, "es.json"))
chain, root_fd = open_chain_of(proof)
expect_os_error("read_config linked", lambda: roots.read_config(root_fd), OSError)
roots.close_chain(chain)

proof, config_path = config_setup("read-config-hardlink", b'{"x":1}\n')
REAL_OS.link(config_path, os.path.join(proof, "other-name.json"))
chain, root_fd = open_chain_of(proof)
expect_refusal("read_config hard link", lambda: roots.read_config(root_fd))
roots.close_chain(chain)

proof = fresh_proof("read-config-directory")
os.mkdir(os.path.join(proof, "es.json"), 0o700)
chain, root_fd = open_chain_of(proof)
expect_refusal("read_config directory", lambda: roots.read_config(root_fd))
roots.close_chain(chain)

def read_config_refusal(name, configure):
    proof, config_path = config_setup(name, b'{"x":1}\n')
    chain, root_fd = open_chain_of(proof)
    proxy = ProxyOS()
    configure(proxy)
    roots.os = proxy
    try:
        expect_refusal(name, lambda: roots.read_config(root_fd))
    finally:
        roots.os = REAL_OS
        roots.close_chain(chain)
    expect_fds_closed(name + " descriptors", proxy.opened)

def config_extra(proxy):
    def read(fd, count):
        data = REAL_OS.read(fd, count)
        if data:
            return data + b" "
        return data
    proxy.read_override = read
read_config_refusal("read_config extra byte", config_extra)
def config_extra_count(proxy):
    def read(fd, count):
        data = REAL_OS.read(fd, count)
        if data and count > len(data):
            return data + b" "
        return data
    proxy.read_override = read
read_config_refusal("read_config reads one extra byte", config_extra_count)
def config_directory_mode(proxy):
    change = {"st_mode": stat.S_IFDIR | 0o700, "st_nlink": 1}
    proxy.fstat_override = lambda info: dict(change) if stat.S_ISREG(info.st_mode) else None
    proxy.stat_override = lambda name, info: dict(change) if name == "es.json" else None
read_config_refusal("read_config directory mode", config_directory_mode)
def config_short(proxy):
    proxy.read_override = lambda fd, count: REAL_OS.read(fd, count)[:-1]
read_config_refusal("read_config short read", config_short)
def config_after_changed(proxy):
    calls = []
    def factory(info):
        calls.append(info)
        if len(calls) == 2:
            return {"st_ctime_ns": info.st_ctime_ns + 1}
        return None
    proxy.fstat_override = lambda info: factory(info) if stat.S_ISREG(info.st_mode) else None
read_config_refusal("read_config changed after read", config_after_changed)
def config_visible_changed(proxy):
    proxy.stat_override = lambda name, info: {"st_mtime_ns": info.st_mtime_ns + 1} if name == "es.json" else None
read_config_refusal("read_config visible changed", config_visible_changed)

proof, config_path = config_setup("read-config-visible-link", b'{"x":1}\n')
chain, root_fd = open_chain_of(proof)
config_other = os.path.join(proof, "other.json")
config_moved = []
class ConfigLinkOS(ProxyOS):
    def open(self, path, flags, *args, **kwargs):
        fd = REAL_OS.open(path, flags, *args, **kwargs)
        self.opened.append(fd)
        self.open_calls.append((path, flags))
        if path == "es.json" and not config_moved:
            config_moved.append(True)
            REAL_OS.rename(config_path, config_other)
            os.symlink("other.json", config_path)
        return fd
proxy = ConfigLinkOS()
roots.os = proxy
try:
    expect_refusal("read_config visible stat without nofollow", lambda: roots.read_config(root_fd))
finally:
    roots.os = REAL_OS
    roots.close_chain(chain)
if not config_moved:
    raise AssertionError("config visible link hook did not run")
expect_fds_closed("read_config visible link", proxy.opened)

proof = fresh_proof("read-config-limit-ok")
path = os.path.join(proof, "es.json")
base = b'{"x":1}'
with REAL_OPEN(path, "wb") as handle:
    handle.write(base + b" " * ((1 << 20) - len(base)))
REAL_OS.chmod(path, 0o600)
chain, root_fd = open_chain_of(proof)
limit_value = roots.read_config(root_fd)
roots.close_chain(chain)
if limit_value != {"x": 1}:
    raise AssertionError(f"1 MiB config gave {limit_value!r}")
proof = fresh_proof("read-config-limit-over")
path = os.path.join(proof, "es.json")
with REAL_OPEN(path, "wb") as handle:
    handle.write(base + b" " * ((1 << 20) + 1 - len(base)))
REAL_OS.chmod(path, 0o600)
chain, root_fd = open_chain_of(proof)
expect_refusal("read_config one byte over limit", lambda: roots.read_config(root_fd))
roots.close_chain(chain)

def profile_setup(label, config_data=None):
    proof = fresh_proof(label)
    binding = roots.bind_fresh_proof(proof, PROOF_ID)
    ops = Ops()
    roots.provision_pair(proof, PROOF_ID, binding, ops)
    path = os.path.join(proof, "es.json")
    if config_data is None:
        data = json.dumps({"execution": {
            "staging_root_dir": os.path.join(proof, "es-staging"),
            "results_root_dir": os.path.join(proof, "es-results"),
        }}).encode("utf-8")
    else:
        data = config_data(proof)
    with REAL_OPEN(path, "wb") as handle:
        handle.write(data)
    REAL_OS.chmod(path, 0o600)
    return proof, binding, ops, path

proof, binding, ops, config_path = profile_setup("profile-ok")
proxy = ProxyOS()
roots.os = proxy
check_ops = Ops()
check_ops.owners = ops.owners.copy()
try:
    if roots.check_profile(proof, PROOF_ID, config_path, check_ops) is not None:
        raise AssertionError("check_profile returned a value")
finally:
    roots.os = REAL_OS
expect_fds_closed("check_profile accepted", proxy.opened)
expected_profile_flags = REAL_OS.O_RDONLY | REAL_OS.O_DIRECTORY | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC
if check_ops.open_flags != [("es-staging", expected_profile_flags), ("es-results", expected_profile_flags)]:
    raise AssertionError(f"profile child open flags = {check_ops.open_flags!r}")

def check_profile_config_refusal(name, make_data):
    proof, binding, ops, path = profile_setup(name, make_data)
    before = os.lstat(path)
    expect_refusal(name, lambda: roots.check_profile(proof, PROOF_ID, path, ops))
    after = os.lstat(path)
    if (before.st_ino, before.st_mode) != (after.st_ino, after.st_mode):
        raise AssertionError(f"{name}: check_profile changed the config file")

for label, make_data in (
    ("malformed config", lambda proof: b"not json\n"),
    ("non UTF-8 config", lambda proof: b'{"execution":"\xff"}\n'),
    ("non object config", lambda proof: b"[]\n"),
    ("missing execution", lambda proof: b"{}\n"),
    ("list execution", lambda proof: b'{"execution":[]}\n'),
    ("missing staging", lambda proof: json.dumps({"execution": {
        "results_root_dir": os.path.join(proof, "es-results"),
    }}).encode("utf-8")),
    ("missing results", lambda proof: json.dumps({"execution": {
        "staging_root_dir": os.path.join(proof, "es-staging"),
    }}).encode("utf-8")),
    ("wrong staging", lambda proof: json.dumps({"execution": {
        "staging_root_dir": os.path.join(proof, "es-staging-other"),
        "results_root_dir": os.path.join(proof, "es-results"),
    }}).encode("utf-8")),
    ("wrong results", lambda proof: json.dumps({"execution": {
        "staging_root_dir": os.path.join(proof, "es-staging"),
        "results_root_dir": os.path.join(proof, "es-results-other"),
    }}).encode("utf-8")),
    ("numeric staging", lambda proof: json.dumps({"execution": {
        "staging_root_dir": 7,
        "results_root_dir": os.path.join(proof, "es-results"),
    }}).encode("utf-8")),
):
    check_profile_config_refusal("profile " + label, make_data)

proof, binding, ops, config_path = profile_setup("profile-config-path")
expect_refusal("profile other config path", lambda: roots.check_profile(proof, PROOF_ID, os.path.join(proof, "other.json"), ops))
expect_refusal("profile config path suffix", lambda: roots.check_profile(proof, PROOF_ID, config_path + "/", ops))
expect_refusal("profile missing config", lambda: roots.check_profile(proof, PROOF_ID, os.path.join(proof, "absent", "es.json"), ops))
REAL_OS.unlink(config_path)
expect_refusal("profile absent es.json", lambda: roots.check_profile(proof, PROOF_ID, config_path, ops))
os.symlink("elsewhere.json", config_path)
expect_refusal("profile linked es.json", lambda: roots.check_profile(proof, PROOF_ID, config_path, ops))

proof, binding, ops, config_path = profile_setup("profile-marker-missing")
REAL_OS.unlink(os.path.join(proof, roots.MARKER))
expect_refusal("profile missing marker", lambda: roots.check_profile(proof, PROOF_ID, config_path, ops))

proof, binding, ops, config_path = profile_setup("profile-marker-linked")
marker = os.path.join(proof, roots.MARKER)
REAL_OS.rename(marker, os.path.join(proof, "other-marker"))
os.symlink(os.path.join(proof, "other-marker"), marker)
expect_refusal("profile linked marker", lambda: roots.check_profile(proof, PROOF_ID, config_path, ops))

proof, binding, ops, config_path = profile_setup("profile-marker-content")
marker = os.path.join(proof, roots.MARKER)
with REAL_OPEN(marker, "rb") as handle:
    data = handle.read()
with REAL_OPEN(marker, "wb") as handle:
    handle.write(b"x" + data[1:])
REAL_OS.chmod(marker, 0o600)
expect_refusal("profile changed marker", lambda: roots.check_profile(proof, PROOF_ID, config_path, ops))

proof, binding, ops, config_path = profile_setup("profile-wrong-proof")
expect_refusal("profile wrong proof id", lambda: roots.check_profile(proof, "other-proof", config_path, ops))

proof, binding, ops, config_path = profile_setup("profile-crafted-bad-id")
info = REAL_OS.lstat(proof)
with REAL_OPEN(os.path.join(proof, roots.MARKER), "wb") as handle:
    handle.write(roots.marker_bytes("bad id", info))
REAL_OS.chmod(os.path.join(proof, roots.MARKER), 0o600)
expect_refusal("profile invalid proof id with crafted marker",
               lambda: roots.check_profile(proof, "bad id", config_path, ops))

proof, binding, ops, config_path = profile_setup("profile-exchanged")
moved = proof + "-moved"
done = []
class ExchangeCheckOS(ProxyOS):
    def stat(self, name, *args, **kwargs):
        info = REAL_OS.stat(name, *args, **kwargs)
        if name == "es.json" and not done:
            done.append(True)
            REAL_OS.rename(proof, moved)
            REAL_OS.mkdir(proof, 0o700)
        return info
proxy = ExchangeCheckOS()
roots.os = proxy
try:
    expect_refusal("profile exchanged while checking", lambda: roots.check_profile(proof, PROOF_ID, config_path, ops))
finally:
    roots.os = REAL_OS
expect_fds_closed("profile exchanged while checking", proxy.opened)
if not done:
    raise AssertionError("profile exchange hook did not run")
if os.listdir(proof) != []:
    raise AssertionError(f"profile check wrote into replacement: {os.listdir(proof)!r}")

def profile_child_refusal(name, configure):
    proof, binding, base_ops, config_path = profile_setup(name)
    ops = Ops()
    ops.owners = base_ops.owners.copy()
    configure(ops)
    expect_refusal(name, lambda: roots.check_profile(proof, PROOF_ID, config_path, ops))

def named_inode_differs(ops):
    def statf(name, info, count):
        if name == "es-staging" and count == 1:
            return {"st_ino": info.st_ino + 1}
        return None
    ops.stat_override = statf
profile_child_refusal("profile named child inode differs", named_inode_differs)
def visible_inode_differs(ops):
    def statf(name, info, count):
        if name == "es-staging" and count == 2:
            return {"st_ino": info.st_ino + 1}
        return None
    ops.stat_override = statf
profile_child_refusal("profile visible child inode differs", visible_inode_differs)
def named_links_zero(ops):
    def statf(name, info, count):
        if name == "es-staging" and count == 1:
            return {"st_nlink": 0}
        return None
    ops.stat_override = statf
profile_child_refusal("profile named child links zero", named_links_zero)
def held_links_zero(ops):
    ops.fstat_override = lambda info, count: {"st_nlink": 0} if count == 1 else None
profile_child_refusal("profile held child links zero", held_links_zero)
def visible_links_zero(ops):
    def statf(name, info, count):
        if name == "es-staging" and count == 2:
            return {"st_nlink": 0}
        return None
    ops.stat_override = statf
profile_child_refusal("profile visible child links zero", visible_links_zero)
def child_uid_differs(ops):
    ops.fstat_override = lambda info, count: {"st_uid": 7} if stat.S_ISDIR(info.st_mode) else None
    ops.stat_override = lambda name, info, count: {"st_uid": 7} if name == "es-staging" else None
profile_child_refusal("profile child user differs", child_uid_differs)
def child_gid_differs(ops):
    ops.fstat_override = lambda info, count: {"st_gid": 9} if stat.S_ISDIR(info.st_mode) else None
    ops.stat_override = lambda name, info, count: {"st_gid": 9} if name == "es-staging" else None
profile_child_refusal("profile child group differs", child_gid_differs)

proof, binding, base_ops, config_path = profile_setup("profile-child-exchange")
child_exchanged = []
class ExchangeChildOps(Ops):
    def open(self, name, flags, *, dir_fd):
        fd = Ops.open(self, name, flags, dir_fd=dir_fd)
        if name == "es-staging" and not child_exchanged:
            child_exchanged.append(True)
            moved = os.path.join(proof, name + "-moved")
            REAL_OS.rename(os.path.join(proof, name), moved)
            os.symlink(os.path.basename(moved), os.path.join(proof, name))
        return fd
exchange_ops = ExchangeChildOps()
exchange_ops.owners = base_ops.owners.copy()
expect_refusal("profile child exchanged for a symbolic link",
               lambda: roots.check_profile(proof, PROOF_ID, config_path, exchange_ops))
if not child_exchanged:
    raise AssertionError("profile child exchange hook did not run")
if [name for name, _ in exchange_ops.open_flags] != ["es-staging"]:
    raise AssertionError(f"profile child exchange opened {exchange_ops.open_flags!r}")
expect_fds_closed("profile child exchanged for a symbolic link", exchange_ops.opened)
print("root helper marker and profile scenarios ok")
`
	runLocalStartRulesRootsPythonOK(t, repo, workspace, body)
}

// TestLocalStartRulesRootHelperProvisionRules holds provision_pair: the
// chown then chmod of each root as 0:0 and 0755 under a restrictive umask,
// each precondition refusing before any owner or mode change, a parent or
// marker exchanged before the next look leaving nothing created or changed,
// the stability checks after each step and at the end, and mkdir or open
// failures closed cleanly.
func TestLocalStartRulesRootHelperProvisionRules(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := `
proof = fresh_proof("provision-umask")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
old_umask = REAL_OS.umask(0o077)
try:
    expect_ok("provision under restrictive umask", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
finally:
    REAL_OS.umask(old_umask)
expect_fds_closed("provision under restrictive umask", ops.opened)
expected_child_flags = REAL_OS.O_RDONLY | REAL_OS.O_DIRECTORY | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC
if ops.open_flags != [("es-staging", expected_child_flags), ("es-results", expected_child_flags)]:
    raise AssertionError(f"child open flags = {ops.open_flags!r}")
if sorted(os.listdir(proof)) != sorted([roots.MARKER, "es-staging", "es-results"]):
    raise AssertionError(f"proof holds {sorted(os.listdir(proof))!r}")
staging_info = REAL_OS.lstat(os.path.join(proof, "es-staging"))
results_info = REAL_OS.lstat(os.path.join(proof, "es-results"))
for info in (staging_info, results_info):
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o755:
        raise AssertionError(f"root mode = {stat.S_IMODE(info.st_mode):04o}, want 0755")
if ops.mkdir_calls != [("es-staging", 0o755), ("es-results", 0o755)]:
    raise AssertionError(f"mkdir calls = {ops.mkdir_calls!r}")
expected_mutations = [
    ("fchown", 0, 0, staging_info.st_dev, staging_info.st_ino),
    ("fchmod", 0o755, staging_info.st_dev, staging_info.st_ino),
    ("fchown", 0, 0, results_info.st_dev, results_info.st_ino),
    ("fchmod", 0o755, results_info.st_dev, results_info.st_ino),
]
if ops.mutations != expected_mutations:
    raise AssertionError(f"mutations = {ops.mutations!r}, want {expected_mutations!r}")
for info in (staging_info, results_info):
    if ops.owners.get((info.st_dev, info.st_ino)) != (0, 0):
        raise AssertionError(f"owner recorded for {info.st_ino} is not 0:0")

def precondition_refusal(name, configure):
    proof = fresh_proof(name)
    binding = roots.bind_fresh_proof(proof, PROOF_ID)
    ops = Ops()
    configure(ops)
    expect_refusal(name, lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
    if ops.mutations != []:
        raise AssertionError(f"{name}: mutations before refusal: {ops.mutations!r}")
    if ops.created != ["es-staging"]:
        raise AssertionError(f"{name}: created {ops.created!r}")
    if REAL_OS.path.lexists(os.path.join(proof, "es-results")):
        raise AssertionError(f"{name}: es-results was created")
    if sorted(os.listdir(proof)) != sorted([roots.MARKER, "es-staging"]):
        raise AssertionError(f"{name}: proof holds {os.listdir(proof)!r}")
    expect_fds_closed(name, ops.opened)

def acquired_non_directory(ops):
    ops.fstat_override = lambda info, count: {"st_mode": stat.S_IFREG | 0o755} if count == 1 else None
    ops.stat_override = lambda name, info, count: {"st_mode": stat.S_IFREG | 0o755} if name == "es-staging" and count == 1 else None
precondition_refusal("provision acquired not a directory", acquired_non_directory)
def acquired_device_differs(ops):
    ops.fstat_override = lambda info, count: {"st_dev": info.st_dev + 1} if count == 1 else None
    ops.stat_override = lambda name, info, count: {"st_dev": info.st_dev + 1} if name == "es-staging" and count == 1 else None
precondition_refusal("provision acquired device differs", acquired_device_differs)
def acquired_user_differs(ops):
    ops.fstat_override = lambda info, count: {"st_uid": info.st_uid + 1} if count == 1 else None
    ops.stat_override = lambda name, info, count: {"st_uid": info.st_uid + 1} if name == "es-staging" and count == 1 else None
precondition_refusal("provision acquired user differs", acquired_user_differs)
def acquired_links_zero(ops):
    ops.fstat_override = lambda info, count: {"st_nlink": 0} if count == 1 else None
    ops.stat_override = lambda name, info, count: {"st_nlink": 0} if name == "es-staging" and count == 1 else None
precondition_refusal("provision acquired links zero", acquired_links_zero)
def acquired_visible_differs(ops):
    ops.stat_override = lambda name, info, count: {"st_ino": info.st_ino + 1} if name == "es-staging" and count == 1 else None
precondition_refusal("provision acquired visible differs", acquired_visible_differs)

proof = fresh_proof("provision-crafted-bad-id")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
info = REAL_OS.lstat(proof)
with REAL_OPEN(os.path.join(proof, roots.MARKER), "wb") as handle:
    handle.write(roots.marker_bytes("bad id", info))
REAL_OS.chmod(os.path.join(proof, roots.MARKER), 0o600)
ops = Ops()
expect_refusal("provision invalid proof id with crafted marker",
               lambda: roots.provision_pair(proof, "bad id", binding, ops))
if ops.created != [] or ops.mutations != []:
    raise AssertionError(f"provision invalid proof id acted: {ops.created!r} {ops.mutations!r}")

proof = fresh_proof("provision-held-group")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
gid_changed = []
ops.after_fchmod = lambda name: gid_changed.append(True)
ops.fstat_override = lambda info, count: {"st_gid": 9} if gid_changed else None
ops.stat_override = lambda name, info, count: {"st_gid": 9} if gid_changed and name == "es-staging" else None
expect_refusal("provision held child group check", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.created != ["es-staging"]:
    raise AssertionError(f"provision held child group created {ops.created!r}")

proof = fresh_proof("provision-held-user")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
uid_changed = []
ops.after_fchmod = lambda name: uid_changed.append(name)
ops.fstat_override = lambda info, count: {"st_uid": 9} if uid_changed and uid_changed[-1] == "es-staging" else None
def held_stat_uid(name, info, count):
    if uid_changed and uid_changed[-1] == "es-staging" and name == "es-staging":
        return {"st_uid": 9}
    return None
ops.stat_override = held_stat_uid
expect_refusal("provision held child user check", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.created != ["es-staging"]:
    raise AssertionError(f"provision held child user created {ops.created!r}")

proof = fresh_proof("provision-held-links")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
links_changed = []
ops.after_fchmod = lambda name: links_changed.append(name)
ops.fstat_override = lambda info, count: {"st_nlink": 0} if links_changed and links_changed[-1] == "es-staging" else None
def held_stat_links(name, info, count):
    if links_changed and links_changed[-1] == "es-staging" and name == "es-staging":
        return {"st_nlink": 0}
    return None
ops.stat_override = held_stat_links
expect_refusal("provision held child links check", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.created != ["es-staging"]:
    raise AssertionError(f"provision held child links created {ops.created!r}")

proof = fresh_proof("provision-held-identity")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
identity_changed = []
ops.after_fchmod = lambda name: identity_changed.append(name)
ops.fstat_override = lambda info, count: {"st_ino": info.st_ino + 1} if identity_changed and identity_changed[-1] == "es-staging" else None
def held_stat_identity(name, info, count):
    if identity_changed and identity_changed[-1] == "es-staging" and name == "es-staging":
        return {"st_ino": info.st_ino + 1}
    return None
ops.stat_override = held_stat_identity
expect_refusal("provision held child identity check", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.created != ["es-staging"]:
    raise AssertionError(f"provision held child identity created {ops.created!r}")

proof = fresh_proof("provision-initial-exchange")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
moved = proof + "-moved"
initial_exchanged = []
original_read_marker = roots.read_marker
def read_marker_with_exchange(root_fd, proof_id, root_stat, binding_arg=None):
    original_read_marker(root_fd, proof_id, root_stat, binding_arg)
    if not initial_exchanged:
        initial_exchanged.append(True)
        REAL_OS.rename(proof, moved)
        REAL_OS.mkdir(proof, 0o700)
roots.read_marker = read_marker_with_exchange
try:
    expect_refusal("provision initial stability check", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
finally:
    roots.read_marker = original_read_marker
if not initial_exchanged:
    raise AssertionError("initial exchange hook did not run")
if ops.created != [] or ops.mutations != [] or ops.mkdir_calls != []:
    raise AssertionError(f"provision acted after initial exchange: {ops.created!r} {ops.mutations!r}")
if os.listdir(proof) != []:
    raise AssertionError(f"new proof holds {os.listdir(proof)!r}")
if os.listdir(moved) != [roots.MARKER]:
    raise AssertionError(f"old proof holds {os.listdir(moved)!r}")
expect_fds_closed("provision initial stability check", ops.opened)

proof = fresh_proof("provision-open-exchange")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
moved = proof + "-moved"
open_exchanged = []
def exchange_after_open(name):
    if name == "es-staging" and not open_exchanged:
        open_exchanged.append(True)
        REAL_OS.rename(proof, moved)
        REAL_OS.mkdir(proof, 0o700)
ops.after_open = exchange_after_open
expect_refusal("provision chain check after open", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.mutations != []:
    raise AssertionError(f"provision mutated after open exchange: {ops.mutations!r}")
if ops.created != ["es-staging"]:
    raise AssertionError(f"created after open exchange = {ops.created!r}")
if os.listdir(proof) != []:
    raise AssertionError(f"new proof holds {os.listdir(proof)!r}")
expect_fds_closed("provision chain check after open", ops.opened)

proof = fresh_proof("provision-marker-early")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
marker_drifted = []
def drift_marker_after_open(name):
    if name == "es-staging" and not marker_drifted:
        marker_drifted.append(True)
        with REAL_OPEN(os.path.join(proof, roots.MARKER), "wb") as handle:
            handle.write(b"drift\n")
        REAL_OS.chmod(os.path.join(proof, roots.MARKER), 0o600)
ops.after_open = drift_marker_after_open
expect_refusal("provision marker check after open", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.mutations != []:
    raise AssertionError(f"provision mutated after marker drift: {ops.mutations!r}")
if ops.created != ["es-staging"]:
    raise AssertionError(f"created after marker drift = {ops.created!r}")
expect_fds_closed("provision marker check after open", ops.opened)

proof = fresh_proof("provision-parent-drift")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
moved = proof + "-moved"
parent_drifted = []
def drift_parent_after_chmod(name):
    if name == "es-staging" and not parent_drifted:
        parent_drifted.append(True)
        REAL_OS.rename(proof, moved)
        REAL_OS.mkdir(proof, 0o700)
ops.after_fchmod = drift_parent_after_chmod
expect_refusal("provision stability check after fchmod", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.created != ["es-staging"]:
    raise AssertionError(f"created after parent drift = {ops.created!r}")
if len(ops.mutations) != 2:
    raise AssertionError(f"mutations after parent drift = {ops.mutations!r}")
if os.listdir(proof) != []:
    raise AssertionError(f"new proof holds {os.listdir(proof)!r}")
expect_fds_closed("provision stability check after fchmod", ops.opened)

proof = fresh_proof("provision-final-stability")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
moved = proof + "-moved"
final_exchanged = []
def exchange_during_final_stat(name, info, count):
    if name == "es-results" and count == 3 and not final_exchanged:
        final_exchanged.append(True)
        REAL_OS.rename(proof, moved)
        REAL_OS.mkdir(proof, 0o700)
    return None
ops.stat_override = exchange_during_final_stat
expect_refusal("provision final stability check", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if not final_exchanged:
    raise AssertionError("final exchange hook did not run")
if ops.created != ["es-staging", "es-results"]:
    raise AssertionError(f"created before final exchange = {ops.created!r}")
if len(ops.mutations) != 4:
    raise AssertionError(f"mutations before final exchange = {ops.mutations!r}")
if os.listdir(proof) != []:
    raise AssertionError(f"new proof holds {os.listdir(proof)!r}")
expect_fds_closed("provision final stability check", ops.opened)

proof = fresh_proof("provision-marker-final")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
marker_final = []
def drift_marker_final(name):
    if name == "es-results" and not marker_final:
        marker_final.append(True)
        with REAL_OPEN(os.path.join(proof, roots.MARKER), "wb") as handle:
            handle.write(b"drift\n")
        REAL_OS.chmod(os.path.join(proof, roots.MARKER), 0o600)
ops.after_fchmod = drift_marker_final
expect_refusal("provision final marker check", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if not marker_final:
    raise AssertionError("final marker hook did not run")
if ops.created != ["es-staging", "es-results"]:
    raise AssertionError(f"created before final marker drift = {ops.created!r}")
expect_fds_closed("provision final marker check", ops.opened)

proof = fresh_proof("provision-mkdir-failure")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
ops.fail_mkdir = "es-staging"
expect_refusal("provision first mkdir failure", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.created != [] or ops.mutations != []:
    raise AssertionError(f"first mkdir failure acted: {ops.created!r} {ops.mutations!r}")
if os.listdir(proof) != [roots.MARKER]:
    raise AssertionError(f"first mkdir failure changed proof: {os.listdir(proof)!r}")
expect_fds_closed("provision first mkdir failure", ops.opened)

proof = fresh_proof("provision-open-failure")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
ops = Ops()
ops.fail_open = "es-staging"
expect_refusal("provision first open failure", lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if ops.created != ["es-staging"] or ops.mutations != []:
    raise AssertionError(f"first open failure acted: {ops.created!r} {ops.mutations!r}")
if sorted(os.listdir(proof)) != sorted([roots.MARKER, "es-staging"]):
    raise AssertionError(f"first open failure changed proof: {os.listdir(proof)!r}")
expect_fds_closed("provision first open failure", ops.opened)

proof = fresh_proof("provision-child-exchange")
binding = roots.bind_fresh_proof(proof, PROOF_ID)
provision_exchanged = []
class ExchangeProvisionOps(Ops):
    def open(self, name, flags, *, dir_fd):
        fd = Ops.open(self, name, flags, dir_fd=dir_fd)
        if name == "es-staging" and not provision_exchanged:
            provision_exchanged.append(True)
            moved = os.path.join(proof, name + "-moved")
            REAL_OS.rename(os.path.join(proof, name), moved)
            os.symlink(os.path.basename(moved), os.path.join(proof, name))
        return fd
ops = ExchangeProvisionOps()
expect_refusal("provision child exchanged for a symbolic link",
               lambda: roots.provision_pair(proof, PROOF_ID, binding, ops))
if not provision_exchanged:
    raise AssertionError("provision child exchange hook did not run")
if ops.created != ["es-staging"]:
    raise AssertionError(f"provision child exchange created {ops.created!r}")
if ops.mutations != []:
    raise AssertionError(f"provision child exchange mutated {ops.mutations!r}")
expect_fds_closed("provision child exchanged for a symbolic link", ops.opened)
print("root helper provision scenarios ok")
`
	runLocalStartRulesRootsPythonOK(t, repo, workspace, body)
}

// TestLocalStartRulesRootHelperMainAndSystemRules holds the helper's fixed
// constants, identity and signature tuples, guarded exception conversion, the
// subcommand dispatch and exit codes of main, its non-root provision refusal
// before the function, its clean line for unexpected errors, and the
// SystemOps methods that reach the real operations.
func TestLocalStartRulesRootHelperMainAndSystemRules(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := `
if roots.PROFILE != "service-root-v1":
    raise AssertionError(f"PROFILE = {roots.PROFILE!r}")
if roots.ROOT_NAMES != ("es-staging", "es-results"):
    raise AssertionError(f"ROOT_NAMES = {roots.ROOT_NAMES!r}")
if (roots.ROOT_UID, roots.ROOT_GID, roots.ROOT_MODE) != (0, 0, 0o755):
    raise AssertionError("ROOT_UID, ROOT_GID or ROOT_MODE changed")
if roots.DIR_FLAGS != (REAL_OS.O_RDONLY | REAL_OS.O_DIRECTORY | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC):
    raise AssertionError(f"DIR_FLAGS = {roots.DIR_FLAGS:o}")
if roots.FILE_FLAGS != (REAL_OS.O_RDONLY | REAL_OS.O_NOFOLLOW | REAL_OS.O_CLOEXEC):
    raise AssertionError(f"FILE_FLAGS = {roots.FILE_FLAGS:o}")

proof = fresh_proof("identity")
info = REAL_OS.lstat(proof)
expected_identity = (
    info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
    info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
)
if roots.identity(info) != expected_identity:
    raise AssertionError(f"identity = {roots.identity(info)!r}")
expected_object = (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))
if roots.object_identity(info) != expected_object:
    raise AssertionError(f"object_identity = {roots.object_identity(info)!r}")
expected_signature = expected_identity + (info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
if roots.file_signature(info) != expected_signature:
    raise AssertionError(f"file_signature = {roots.file_signature(info)!r}")

for kind in (OSError, ValueError, TypeError, UnicodeError, KeyError, IndexError):
    def fail(kind=kind):
        raise kind("detail")
    wrapped = roots.guarded(fail)
    try:
        wrapped()
    except roots.Refusal as error:
        if str(error) != "":
            raise AssertionError(f"guarded {kind.__name__} gave message {str(error)!r}")
    except Exception as error:
        raise AssertionError(f"guarded let {kind.__name__} escape as {type(error).__name__}") from error
    else:
        raise AssertionError(f"guarded accepted {kind.__name__}")

def refusal():
    raise roots.Refusal("kept")
try:
    roots.guarded(refusal)()
except roots.Refusal as error:
    if str(error) != "kept":
        raise AssertionError(f"guarded changed Refusal to {str(error)!r}")
else:
    raise AssertionError("guarded swallowed Refusal")
if roots.guarded(lambda: 42)() != 42:
    raise AssertionError("guarded changed the result")

class EuidOS(ProxyOS):
    def __init__(self, euid):
        super().__init__()
        self.euid = euid
    def __getattr__(self, name):
        if name == "geteuid":
            return lambda: self.euid
        return getattr(REAL_OS, name)

calls = []
original_functions = {
    "preflight_path": roots.preflight_path,
    "bind_fresh_proof": roots.bind_fresh_proof,
    "provision_pair": roots.provision_pair,
    "check_profile": roots.check_profile,
}
def record(name, result=None):
    def wrapper(*args):
        calls.append((name, args))
        return result
    return wrapper

def invoke(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = roots.main(argv)
    return code, out.getvalue(), err.getvalue()

roots.preflight_path = record("preflight_path")
roots.bind_fresh_proof = record("bind_fresh_proof", "1:2:3")
roots.provision_pair = record("provision_pair")
roots.check_profile = record("check_profile")
roots.os = EuidOS(0)
try:
    result = invoke(["script", "preflight", "/p", "id"])
    if result != (0, "", "") or calls != [("preflight_path", ("/p", "id"))]:
        raise AssertionError(f"preflight dispatch gave {result!r} with {calls!r}")
    calls.clear()
    result = invoke(["script", "bind", "/p", "id"])
    if result != (0, "1:2:3\n", "") or calls != [("bind_fresh_proof", ("/p", "id"))]:
        raise AssertionError(f"bind dispatch gave {result!r} with {calls!r}")
    calls.clear()
    result = invoke(["script", "provision", "/p", "id", "1:2:3"])
    if result != (0, "", "") or calls != [("provision_pair", ("/p", "id", "1:2:3"))]:
        raise AssertionError(f"provision dispatch gave {result!r} with {calls!r}")
    calls.clear()
    result = invoke(["script", "check", "/p", "id", "/p/es.json"])
    if result != (0, "", "") or calls != [("check_profile", ("/p", "id", "/p/es.json"))]:
        raise AssertionError(f"check dispatch gave {result!r} with {calls!r}")
    calls.clear()
    roots.os = EuidOS(501)
    result = invoke(["script", "provision", "/p", "id", "1:2:3"])
    invalid = (1, "", "supported-local execution roots invalid\n")
    if result != invalid or calls != []:
        raise AssertionError(f"non-root provision gave {result!r} with {calls!r}")
    for argv in (
        ["script"],
        ["script", "unknown", "/p", "id"],
        ["script", "preflight", "/p"],
        ["script", "bind", "/p", "id", "extra"],
        ["script", "check", "/p", "id"],
    ):
        result = invoke(argv)
        if result != invalid or calls != []:
            raise AssertionError(f"bad arguments {argv!r} gave {result!r} with {calls!r}")
    roots.os = EuidOS(0)
    for argv in (
        ["script", "preflight", "/p", "id", "extra"],
        ["script", "provision", "/p", "id", "1:2:3", "extra"],
        ["script", "check", "/p", "id", "/p/es.json", "extra"],
    ):
        calls.clear()
        result = invoke(argv)
        if result != invalid or calls != []:
            raise AssertionError(f"one argument too many {argv!r} gave {result!r} with {calls!r}")
    for name, error in (
        ("bind_fresh_proof", roots.Refusal("secret")),
        ("bind_fresh_proof", RuntimeError("boom")),
        ("preflight_path", KeyError("missing")),
    ):
        def raise_error(*args, error=error):
            raise error
        setattr(roots, name, raise_error)
        result = invoke(["script", "bind" if name == "bind_fresh_proof" else "preflight", "/p", "id"])
        if result != invalid:
            raise AssertionError(f"{name} error gave {result!r}")
finally:
    for name, function in original_functions.items():
        setattr(roots, name, function)
    roots.os = REAL_OS

default_proof = fresh_proof("default-ops")
default_binding = roots.bind_fresh_proof(default_proof, PROOF_ID)
default_ops = Ops()
system_ops_calls = []
saved_system_ops = roots.SystemOps
def make_system_ops():
    system_ops_calls.append(True)
    return default_ops
roots.SystemOps = make_system_ops
try:
    roots.provision_pair(default_proof, PROOF_ID, default_binding)
    default_config = os.path.join(default_proof, "es.json")
    default_payload = json.dumps({"execution": {
        "staging_root_dir": os.path.join(default_proof, "es-staging"),
        "results_root_dir": os.path.join(default_proof, "es-results"),
    }}).encode("utf-8")
    with REAL_OPEN(default_config, "wb") as handle:
        handle.write(default_payload)
    REAL_OS.chmod(default_config, 0o600)
    roots.check_profile(default_proof, PROOF_ID, default_config)
finally:
    roots.SystemOps = saved_system_ops
if len(system_ops_calls) != 2:
    raise AssertionError(f"SystemOps default was used {len(system_ops_calls)} times, want 2")
if default_ops.created != ["es-staging", "es-results"]:
    raise AssertionError(f"default provision created {default_ops.created!r}")
if [entry[0] for entry in default_ops.mutations] != ["fchown", "fchmod", "fchown", "fchmod"]:
    raise AssertionError(f"default provision mutations {default_ops.mutations!r}")
expect_fds_closed("default operations", default_ops.opened)

folder = tempfile.mkdtemp(prefix="system-ops-", dir=WORKSPACE)
root_fd = REAL_OS.open(folder, roots.DIR_FLAGS)
child_fd = None
try:
    ops = roots.SystemOps()
    ops.mkdir("child", 0o700, dir_fd=root_fd)
    named = ops.stat("child", dir_fd=root_fd, follow_symlinks=False)
    if not stat.S_ISDIR(named.st_mode):
        raise AssertionError("SystemOps.stat child is not a directory")
    child_fd = ops.open("child", roots.DIR_FLAGS, dir_fd=root_fd)
    held = ops.fstat(child_fd)
    if (held.st_dev, held.st_ino, held.st_mode) != (named.st_dev, named.st_ino, named.st_mode):
        raise AssertionError("SystemOps functions disagree on the child")
    ops.fchmod(child_fd, 0o750)
    changed = ops.stat("child", dir_fd=root_fd, follow_symlinks=False)
    if stat.S_IMODE(changed.st_mode) != 0o750:
        raise AssertionError(f"SystemOps.fchmod gave {stat.S_IMODE(changed.st_mode):04o}")
    ops.fchown(child_fd, REAL_OS.geteuid(), REAL_OS.getegid())
    owned = ops.stat("child", dir_fd=root_fd, follow_symlinks=False)
    if (owned.st_uid, owned.st_gid) != (REAL_OS.geteuid(), REAL_OS.getegid()):
        raise AssertionError(f"SystemOps.fchown gave owner {owned.st_uid}:{owned.st_gid}")
finally:
    if child_fd is not None:
        REAL_OS.close(child_fd)
    REAL_OS.close(root_fd)
print("root helper main and system scenarios ok")
`
	runLocalStartRulesRootsPythonOK(t, repo, workspace, body)
}

// TestLocalStartRulesRootHelperCommandLine holds the executable boundary of
// scripts/internal/supported_local_execution_roots.py: every refusal exits 1
// with one line and no traceback, preflight creates nothing, bind prints the
// binding once, and non-root provision changes nothing.
func TestLocalStartRulesRootHelperCommandLine(t *testing.T) {
	t.Parallel()
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(repo, "scripts", "internal", "supported_local_execution_roots.py")
	run := func(args ...string) (string, string, int) {
		t.Helper()
		command := exec.Command(python, append([]string{"-I", "-B", script}, args...)...)
		command.Env = auditControlledScriptEnv(t)
		var stdout, stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		err := command.Run()
		code := 0
		if err != nil {
			exit, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("the root helper could not run: %v", err)
			}
			code = exit.ExitCode()
		}
		return stdout.String(), stderr.String(), code
	}
	invalid := "supported-local execution roots invalid\n"
	for _, args := range [][]string{nil, {"unknown"}, {"preflight", "only"}} {
		stdout, stderr, code := run(args...)
		if code != 1 || stdout != "" || stderr != invalid {
			t.Fatalf("args %q: exit=%d stdout=%q stderr=%q, want exit 1 and %q", args, code, stdout, stderr, invalid)
		}
	}
	proof := filepath.Join(workspace, "proof")
	stdout, stderr, code := run("preflight", proof, "fixture-proof")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("preflight fresh: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Lstat(proof); !os.IsNotExist(err) {
		t.Fatalf("preflight created the proof path: %v", err)
	}
	if err := os.Mkdir(proof, 0o700); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = run("preflight", proof, "fixture-proof")
	if code != 1 || stderr != invalid {
		t.Fatalf("preflight existing: exit=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = run("bind", proof, "fixture-proof")
	marker, err := os.Lstat(filepath.Join(proof, ".supported-local-es-root-binding-v1"))
	if err != nil {
		t.Fatalf("bind wrote no marker: %v", err)
	}
	info, err := os.Lstat(proof)
	if err != nil {
		t.Fatal(err)
	}
	wantBinding := fmt.Sprintf("%d:%d:%d\n", info.Sys().(*syscall.Stat_t).Dev, info.Sys().(*syscall.Stat_t).Ino, marker.Sys().(*syscall.Stat_t).Ino)
	if code != 0 || stdout != wantBinding || stderr != "" {
		t.Fatalf("bind: exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, wantBinding)
	}
	stdout, stderr, code = run("bind", proof, "fixture-proof")
	if code != 1 || stdout != "" || stderr != invalid {
		t.Fatalf("second bind: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if os.Geteuid() == 0 {
		return
	}
	stdout, stderr, code = run("provision", proof, "fixture-proof", strings.TrimSuffix(wantBinding, "\n"))
	if code != 1 || stdout != "" || stderr != invalid {
		t.Fatalf("non-root provision: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	entries, err := os.ReadDir(proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != ".supported-local-es-root-binding-v1" {
		t.Fatalf("non-root provision changed proof: %v", entries)
	}
}

const testLocalStartRulesRecordHelper = `#!/bin/sh
record() {
  printf '%s' "$1" >> "$L_EVENTS"
  shift
  for arg in "$@"
  do
    printf '\0%s' "$arg" >> "$L_EVENTS"
  done
  printf '\n' >> "$L_EVENTS"
}
`

const testLocalStartRulesFakeDocker = `#!/bin/sh
. "$L_HELPER"
record docker "$@"
case "$1" in
  image)
    if [ "${2:-}" = inspect ]; then
      exit "${L_IMAGE_INSPECT_EXIT:-0}"
    fi ;;
  rm)
    if [ "${2:-}" = -f ]; then
      if [ -n "${L_RM_ERR:-}" ]; then
        printf '%s\n' "$L_RM_ERR" >&2
      fi
      exit "${L_RM_EXIT:-0}"
    fi ;;
  run)
    if [ -n "${L_RUN_PID:-}" ]; then
      printf '%s\n' "$$" > "$L_RUN_PID"
    fi
    printf '%s\n' "$PWD" > "$L_RUN_PWD"
    if [ -n "${L_RUN_ERR:-}" ]; then
      printf '%s\n' "$L_RUN_ERR" >&2
    fi
    exit "${L_RUN_EXIT:-0}" ;;
  build)
    printf 'synthetic build stdout\n'
    printf 'synthetic build stderr\n' >&2
    exit "${L_BUILD_EXIT:-1}" ;;
esac
exit 97
`

const testLocalStartRulesFakeID = `#!/bin/sh
. "$L_HELPER"
record id "$@"
[ "$#" -eq 1 ] || exit 96
case "$L_ID_MODE:$1" in
  real:-u|real:-g)
    exec "$L_REAL_ID" "$1" ;;
  fake:-u)
    printf '%s\n' "$L_FAKE_UID"
    exit 0 ;;
  fake:-g)
    printf '%s\n' "$L_FAKE_GID"
    exit 0 ;;
  fail:-u|fail:-g)
    printf 'id: synthetic failure\n' >&2
    exit 1 ;;
esac
exit 96
`

const testLocalStartRulesFakePython = `#!/bin/sh
. "$L_HELPER"
CHECKER="$L_REPO/scripts/internal/service_paths_host_check.py"
ROOTS="$L_REPO/scripts/internal/supported_local_execution_roots.py"
first="${1:-}"
second="${2:-}"
third="${3:-}"
fourth="${4:-}"
ninth="${9:-}"
if [ "$first" = -I ] && [ "$second" = -X ] && [ "$third" = utf8 ] && [ "$fourth" = "$CHECKER" ]; then
  record python "$@"
  if [ -n "${L_PATHS_REFUSE:-}" ]; then
    printf '%s\n' "$L_PATHS_REFUSE" >&2
    exit 1
  fi
  exit 0
fi
if [ "$first" = -I ] && [ "$second" = -X ] && [ "$third" = utf8 ] && [ "$fourth" = "$ROOTS" ]; then
  record python "$@"
  if [ -n "${L_ROOT_REFUSE:-}" ]; then
    printf '%s\n' "$L_ROOT_REFUSE" >&2
    exit 1
  fi
  exit "${L_ROOT_EXIT:-0}"
fi
if [ "$first" = -I ] && [ "$second" = -X ] && [ "$third" = utf8 ] && [ "$fourth" = - ] && [ "$ninth" = "$CHECKER" ]; then
  record python "$@"
  if [ -n "${L_ARS_REFUSE:-}" ]; then
    printf '%s\n' "$L_ARS_REFUSE" >&2
    exit 1
  fi
  if [ -n "${L_ARS_SLEEP_FILE:-}" ]; then
    : > "$L_ARS_SLEEP_FILE"
    exec sleep 60
  fi
  exit 0
fi
exec "$L_REAL_PYTHON" "$@"
`

const testLocalStartRulesFakeSudo = `#!/bin/sh
. "$L_HELPER"
record sudo "$@"
if [ "${1:-}" = -n ] && [ "${2:-}" = true ]; then
  exit "${L_SUDO_TRUE_EXIT:-1}"
fi
shift 2
exec "$@"
`

const testLocalStartRulesFakeNomad = `#!/bin/sh
. "$L_HELPER"
record nomad "$@"
if [ -n "${L_NOMAD_PID:-}" ]; then
  printf '%s\n' "$$" > "$L_NOMAD_PID"
fi
exit "${L_NOMAD_EXIT:-0}"
`

type LocalStartRulesLauncherFixture struct {
	repo       string
	workspace  string
	proof      string
	bin        string
	helper     string
	events     string
	runPwd     string
	bringupDir string
	config     string
	dockerfile string
	image      string
	realID     string
	realPython string
}

func newLocalStartRulesLauncherFixture(t *testing.T) *LocalStartRulesLauncherFixture {
	t.Helper()
	repo, err := filepath.EvalSymlinks(executionPlatformRepoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	realID, err := exec.LookPath("id")
	if err != nil {
		t.Fatal(err)
	}
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proof := filepath.Join(workspace, "proof")
	bin := filepath.Join(workspace, "bin")
	for _, folder := range []string{proof, bin} {
		if err := os.Mkdir(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	helper := filepath.Join(bin, "record.sh")
	writeLocalStartRulesFile(t, helper, []byte(testLocalStartRulesRecordHelper), 0o700)
	for name, body := range map[string]string{
		"docker":  testLocalStartRulesFakeDocker,
		"id":      testLocalStartRulesFakeID,
		"python3": testLocalStartRulesFakePython,
		"sudo":    testLocalStartRulesFakeSudo,
		"nomad":   testLocalStartRulesFakeNomad,
	} {
		writeLocalStartRulesFile(t, filepath.Join(bin, name), []byte(body), 0o700)
	}
	dockerfile := filepath.Join(proof, "Dockerfile")
	writeLocalStartRulesFile(t, dockerfile, []byte("synthetic fixture\n"), 0o600)
	f := &LocalStartRulesLauncherFixture{
		repo:       repo,
		workspace:  workspace,
		proof:      proof,
		bin:        bin,
		helper:     helper,
		events:     filepath.Join(workspace, "events"),
		runPwd:     filepath.Join(workspace, "run-pwd"),
		bringupDir: filepath.Join(workspace, "bringup"),
		config:     filepath.Join(workspace, "missing.json"),
		dockerfile: dockerfile,
		image:      "execution-substrate/control-plane:supported-local",
	}
	f.realID = realID
	f.realPython = realPython
	return f
}

func (f *LocalStartRulesLauncherFixture) LocalStartRulesWriteConfig(t *testing.T, path string, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	writeLocalStartRulesFile(t, path, data, 0o600)
	return data
}

func (f *LocalStartRulesLauncherFixture) LocalStartRulesRun(t *testing.T, script string, overrides ...string) (string, string, int) {
	t.Helper()
	command := exec.Command("/bin/bash", filepath.Join(f.repo, "scripts", script))
	command.Dir = f.workspace
	command.Env = f.LocalStartRulesEnv(t, overrides...)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	code := 0
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("the launcher %s could not run: %v", script, err)
		}
		code = exit.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func (f *LocalStartRulesLauncherFixture) LocalStartRulesEnv(t *testing.T, overrides ...string) []string {
	t.Helper()
	base := []string{
		"PATH=" + f.bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
		"L_HELPER=" + f.helper,
		"L_EVENTS=" + f.events,
		"L_RUN_PWD=" + f.runPwd,
		"L_REPO=" + f.repo,
		"L_REAL_ID=" + f.realID,
		"L_REAL_PYTHON=" + f.realPython,
		"L_ID_MODE=fake",
		"L_FAKE_UID=4242",
		"L_FAKE_GID=4343",
		"BRINGUP_DIR=" + f.bringupDir,
		"CONTROL_PLANE_IMAGE=" + f.image,
		"CONTROL_PLANE_IMAGE_BUILD=never",
		"CONTROL_PLANE_TARGETARCH=amd64",
		"CONTROL_PLANE_DOCKERFILE=" + f.dockerfile,
	}
	return auditControlledScriptEnv(t, append(base, overrides...)...)
}

func (f *LocalStartRulesLauncherFixture) LocalStartRulesEvents(t *testing.T) [][]string {
	t.Helper()
	data, err := os.ReadFile(f.events)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	events := make([][]string, 0, len(lines))
	for _, line := range lines {
		events = append(events, strings.Split(line, "\x00"))
	}
	return events
}

func (f *LocalStartRulesLauncherFixture) LocalStartRulesRequireEvents(t *testing.T, want ...[]string) {
	t.Helper()
	got := f.LocalStartRulesEvents(t)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stand-in calls = %q, want %q", got, want)
	}
}

func (f *LocalStartRulesLauncherFixture) LocalStartRulesRequireRunPwd(t *testing.T, want string) {
	t.Helper()
	data, err := os.ReadFile(f.runPwd)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSuffix(string(data), "\n"); got != want {
		t.Fatalf("docker run working directory = %q, want %q", got, want)
	}
}

func LocalStartRulesParts(parts ...string) []string {
	return parts
}

func LocalStartRulesContainerName(bringupDir, service string) string {
	digest := sha256.Sum256([]byte(bringupDir))
	return "execution-substrate-" + hex.EncodeToString(digest[:])[:12] + "-" + service
}

func LocalStartRulesRW(path string) string {
	return path + ":" + path + ":rw"
}

func LocalStartRulesRO(path string) string {
	return path + ":" + path + ":ro"
}

func LocalStartRulesSorted(paths ...string) []string {
	result := append([]string{}, paths...)
	sort.Strings(result)
	return result
}

func LocalStartRulesMountArgs(specs ...string) []string {
	args := []string{}
	for _, spec := range specs {
		args = append(args, "-v", spec)
	}
	return args
}

func LocalStartRulesRunArgs(name, user string, specs []string, image, binary, config string) []string {
	args := []string{"run", "--rm", "--name", name, "--network", "host"}
	if user != "" {
		args = append(args, "--user", user)
	}
	args = append(args, LocalStartRulesMountArgs(specs...)...)
	return append(args, image, binary, "-config", config)
}

func printLocalStartRulesLine(t *testing.T, args ...string) string {
	t.Helper()
	program := "printf '+ '\nprintf '%q ' \"$@\"\nprintf '\\n'\n"
	command := exec.Command("/bin/bash", append([]string{"-c", program, "bash"}, args...)...)
	command.Env = auditControlledScriptEnv(t)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("format the printed command: %v\n%s", err, output)
	}
	return string(output)
}

type LocalStartRulesServiceLaunch struct {
	f         *LocalStartRulesLauncherFixture
	service   string
	script    string
	binary    string
	config    string
	name      string
	specs     []string
	dockerRun []string
	fullRun   []string
	pathCheck []string
	events    [][]string
}

func newLocalStartRulesServiceLaunch(t *testing.T, service string) *LocalStartRulesServiceLaunch {
	t.Helper()
	f := newLocalStartRulesLauncherFixture(t)
	config := filepath.Join(f.proof, service+" config.json")
	scripts := map[string]string{"ars": "02_start_ars.sh", "egs": "03_start_egs.sh", "ags": "04_start_ags.sh", "es": "05_start_es.sh"}
	launch := &LocalStartRulesServiceLaunch{
		f:       f,
		service: service,
		script:  scripts[service],
		binary:  "/usr/local/bin/" + service,
		config:  config,
		name:    LocalStartRulesContainerName(f.bringupDir, service),
	}
	key := filepath.Join(f.proof, "tls", "key.pem")
	if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
		t.Fatal(err)
	}
	writeLocalStartRulesFile(t, key, nil, 0o600)
	checker := filepath.Join(f.repo, "scripts", "internal", "service_paths_host_check.py")
	euid := strconv.Itoa(os.Geteuid())
	switch service {
	case "ars":
		indexDir := filepath.Join(f.proof, "ars-index")
		runtime := filepath.Join(f.proof, "ars-runtime")
		storage := filepath.Join(f.proof, "ars-storage")
		for _, folder := range []string{indexDir, runtime, storage} {
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		index := filepath.Join(indexDir, "index.json")
		writeLocalStartRulesFile(t, index, []byte("{}\n"), 0o600)
		f.LocalStartRulesWriteConfig(t, config, map[string]any{
			"tls":     map[string]any{"key_file": key},
			"storage": map[string]any{"root_dir": storage, "index_file": index, "runtime_dir": runtime},
		})
		rw := []string{LocalStartRulesRW(indexDir), LocalStartRulesRW(runtime), LocalStartRulesRW(storage)}
		ro := []string{LocalStartRulesRO(config), LocalStartRulesRO(key)}
		launch.specs = append(rw, ro...)
	case "egs", "ags":
		f.LocalStartRulesWriteConfig(t, config, map[string]any{"tls": map[string]any{"key_file": key}})
		launch.specs = []string{LocalStartRulesRO(config), LocalStartRulesRO(key)}
	case "es":
		state := filepath.Join(f.proof, "es-state")
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Fatal(err)
		}
		staging := filepath.Join(f.proof, "es-staging")
		results := filepath.Join(f.proof, "es-results")
		f.LocalStartRulesWriteConfig(t, config, map[string]any{
			"state": map[string]any{"dir": state},
			"execution": map[string]any{
				"staging_root_dir": staging,
				"results_root_dir": results,
			},
			"tls": map[string]any{"key_file": key},
		})
		launch.specs = []string{
			LocalStartRulesRW(results),
			LocalStartRulesRW(staging),
			LocalStartRulesRW(state),
			LocalStartRulesRO(config),
			LocalStartRulesRO(key),
		}
	}
	launch.dockerRun = LocalStartRulesRunArgs(launch.name, "4242:4343", launch.specs, f.image, launch.binary, config)
	launch.fullRun = append([]string{"docker"}, launch.dockerRun...)
	launch.pathCheck = []string{"-I", "-X", "utf8", checker, service, config, "4242", euid}
	idEvents := [][]string{LocalStartRulesParts("id", "-u"), LocalStartRulesParts("id", "-g")}
	imageEvent := LocalStartRulesParts("docker", "image", "inspect", f.image)
	rmEvent := LocalStartRulesParts("docker", "rm", "-f", launch.name)
	runEvent := append([]string{"docker"}, launch.dockerRun...)
	if service == "ars" {
		inline := []string{"python", "-I", "-X", "utf8", "-", config, "4242:4343", f.image, launch.name, checker}
		inline = append(inline, launch.specs...)
		stopEvent := LocalStartRulesParts("docker", "stop", launch.name)
		launch.events = [][]string{idEvents[0], idEvents[1], imageEvent, stopEvent, rmEvent, inline, runEvent}
		return launch
	}
	pathEvent := append([]string{"python"}, launch.pathCheck...)
	launch.events = [][]string{idEvents[0], idEvents[1], imageEvent, pathEvent, rmEvent, runEvent}
	return launch
}

// TestLocalStartRulesServiceLauncherConfigAndIdentity holds the start
// scripts' first refusals: a missing or unreadable config variable, a missing
// or unreadable file, and an id failure that names the service and happens
// before any image, storage or container effect.
func TestLocalStartRulesServiceLauncherConfigAndIdentity(t *testing.T) {
	t.Parallel()
	services := []struct{ name, script, label string }{
		{"ars", "02_start_ars.sh", "ARS"},
		{"egs", "03_start_egs.sh", "EGS"},
		{"ags", "04_start_ags.sh", "AGS"},
		{"es", "05_start_es.sh", "ES"},
	}
	for _, service := range services {
		t.Run(service.label+" missing config variable", func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			stdout, stderr, code := f.LocalStartRulesRun(t, service.script, envVar+"=")
			want := service.label + "_CONFIG is required\n"
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
			}
			f.LocalStartRulesRequireEvents(t)
		})
		t.Run(service.label+" missing config file", func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			missing := filepath.Join(f.workspace, "missing-"+service.name+".json")
			stdout, stderr, code := f.LocalStartRulesRun(t, service.script, envVar+"="+missing)
			want := service.label + "_CONFIG must point to a readable file: " + missing + "\n"
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
			}
			f.LocalStartRulesRequireEvents(t)
		})
		if os.Geteuid() != 0 {
			t.Run(service.label+" unreadable config file", func(t *testing.T) {
				t.Parallel()
				f := newLocalStartRulesLauncherFixture(t)
				envVar := strings.ToUpper(service.name) + "_CONFIG"
				config := filepath.Join(f.proof, service.name+".json")
				writeLocalStartRulesFile(t, config, []byte("{}\n"), 0o000)
				stdout, stderr, code := f.LocalStartRulesRun(t, service.script, envVar+"="+config)
				want := service.label + "_CONFIG must point to a readable file: " + config + "\n"
				if code != 1 || stdout != "" || stderr != want {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
				}
				f.LocalStartRulesRequireEvents(t)
			})
		}
		t.Run(service.label+" bad id names the service before effects", func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			config := filepath.Join(f.proof, service.name+".json")
			writeLocalStartRulesFile(t, config, []byte("{}\n"), 0o600)
			stdout, stderr, code := f.LocalStartRulesRun(t, service.script,
				envVar+"="+config, "L_ID_MODE=fake", "L_FAKE_UID=staff1", "L_FAKE_GID=4343")
			want := "cannot run " + service.label + " as the operator: id -u and id -g must print numeric IDs, got staff1 and 4343\n"
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
			}
			f.LocalStartRulesRequireEvents(t, LocalStartRulesParts("id", "-u"), LocalStartRulesParts("id", "-g"))
		})
	}
}

// TestLocalStartRulesServiceLauncherRunCommands holds the complete stand-in
// call list, arguments, working directory, printed command and exit code of
// each generic launcher, the ignored docker rm failure, a refused host check
// after the image and before any container, a refused ARS storage check after
// ARS's container removal and before its passed-check file, the ES generic and
// service-root-v1 paths, ES staging preflight refusals, and the build log path.
func TestLocalStartRulesServiceLauncherRunCommands(t *testing.T) {
	t.Parallel()
	services := []struct{ name, label, script string }{
		{"egs", "EGS", "03_start_egs.sh"},
		{"ags", "AGS", "04_start_ags.sh"},
		{"ars", "ARS", "02_start_ars.sh"},
		{"es", "ES", "05_start_es.sh"},
	}
	for _, service := range services {
		t.Run(service.label+" launch commands exactly", func(t *testing.T) {
			t.Parallel()
			launch := newLocalStartRulesServiceLaunch(t, service.name)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			passed := filepath.Join(launch.f.workspace, "passed")
			if service.name == "ars" {
				writeLocalStartRulesFile(t, passed, []byte("stale\n"), 0o600)
			}
			stdout, stderr, code := launch.f.LocalStartRulesRun(t, launch.script,
				envVar+"="+launch.config, "ARS_STORAGE_CHECK_PASSED_FILE="+passed)
			wantStdout := printLocalStartRulesLine(t, launch.fullRun...)
			if code != 0 || stdout != wantStdout || stderr != "" {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 and stdout %q", code, stdout, stderr, wantStdout)
			}
			launch.f.LocalStartRulesRequireEvents(t, launch.events...)
			launch.f.LocalStartRulesRequireRunPwd(t, launch.f.repo)
			if service.name == "ars" {
				data, err := os.ReadFile(passed)
				if err != nil || string(data) != "" {
					t.Fatalf("ARS passed-check file = %q (err=%v), want empty", data, err)
				}
			}
			if service.name == "es" {
				for _, name := range []string{"es-staging", "es-results"} {
					info, err := os.Stat(filepath.Join(launch.f.proof, name))
					if err != nil || !info.IsDir() {
						t.Fatalf("generic ES did not create root %s: %v %v", name, info, err)
					}
				}
			}
		})
		t.Run(service.label+" docker rm failure ignored and exit code propagates", func(t *testing.T) {
			t.Parallel()
			launch := newLocalStartRulesServiceLaunch(t, service.name)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			stdout, stderr, code := launch.f.LocalStartRulesRun(t, launch.script,
				envVar+"="+launch.config, "L_RM_EXIT=1", "L_RM_ERR=rm: synthetic failure",
				"L_RUN_EXIT=37", "L_RUN_ERR=docker: synthetic run failure")
			wantStdout := printLocalStartRulesLine(t, launch.fullRun...)
			wantStderr := "docker: synthetic run failure\n"
			if code != 37 || stdout != wantStdout || stderr != wantStderr {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 37, stdout %q, stderr %q", code, stdout, stderr, wantStdout, wantStderr)
			}
			launch.f.LocalStartRulesRequireEvents(t, launch.events...)
			launch.f.LocalStartRulesRequireRunPwd(t, launch.f.repo)
		})
		t.Run(service.label+" build failure names the log path", func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			config := filepath.Join(f.proof, service.name+".json")
			writeLocalStartRulesFile(t, config, []byte("{}\n"), 0o600)
			stdout, stderr, code := f.LocalStartRulesRun(t, service.script,
				envVar+"="+config, "CONTROL_PLANE_IMAGE_BUILD=always",
				"L_IMAGE_INSPECT_EXIT=1", "L_BUILD_EXIT=1")
			wantLog := filepath.Join(f.bringupDir, "logs", "control-plane-image-build.log")
			wantStdout := "==> building control-plane image " + f.image + "\n"
			wantStderr := "control-plane image build failed; see " + wantLog + "\n"
			if code != 1 || stdout != wantStdout || stderr != wantStderr {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1, stdout %q, stderr %q", code, stdout, stderr, wantStdout, wantStderr)
			}
			buildEvent := LocalStartRulesParts("docker", "build", "--build-arg", "TARGETARCH=amd64",
				"-t", f.image, "-f", f.dockerfile, f.repo)
			f.LocalStartRulesRequireEvents(t,
				LocalStartRulesParts("id", "-u"),
				LocalStartRulesParts("id", "-g"),
				LocalStartRulesParts("docker", "image", "inspect", f.image),
				buildEvent,
			)
			logData, err := os.ReadFile(wantLog)
			if err != nil {
				t.Fatal(err)
			}
			wantLogData := "synthetic build stdout\nsynthetic build stderr\n"
			if string(logData) != wantLogData {
				t.Fatalf("build log = %q, want %q", logData, wantLogData)
			}
		})
	}

	for _, service := range []struct{ name, label string }{
		{"egs", "EGS"},
		{"ags", "AGS"},
		{"es", "ES"},
	} {
		t.Run(service.label+" host check refusal before rm and run", func(t *testing.T) {
			t.Parallel()
			launch := newLocalStartRulesServiceLaunch(t, service.name)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			refusal := service.label + " start refused: synthetic paths"
			stdout, stderr, code := launch.f.LocalStartRulesRun(t, launch.script,
				envVar+"="+launch.config, "L_PATHS_REFUSE="+refusal)
			if code != 1 || stdout != "" || stderr != refusal+"\n" {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, refusal+"\n")
			}
			launch.f.LocalStartRulesRequireEvents(t, launch.events[:4]...)
		})
	}

	t.Run("ARS storage check refusal stops before passed file and run", func(t *testing.T) {
		t.Parallel()
		launch := newLocalStartRulesServiceLaunch(t, "ars")
		passed := filepath.Join(launch.f.workspace, "passed")
		refusal := "ARS storage check failed: synthetic storage"
		stdout, stderr, code := launch.f.LocalStartRulesRun(t, launch.script,
			"ARS_CONFIG="+launch.config, "ARS_STORAGE_CHECK_PASSED_FILE="+passed, "L_ARS_REFUSE="+refusal)
		if code != 1 || stdout != "" || stderr != refusal+"\n" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, refusal+"\n")
		}
		launch.f.LocalStartRulesRequireEvents(t, launch.events[:6]...)
		if _, err := os.Lstat(passed); !os.IsNotExist(err) {
			t.Fatalf("refused ARS check created the passed file: %v", err)
		}
		if _, err := os.Lstat(launch.f.runPwd); !os.IsNotExist(err) {
			t.Fatalf("refused ARS check ran a container: %v", err)
		}
	})

	t.Run("ES staging preflight refusals and profile launch", func(t *testing.T) {
		t.Parallel()
		for _, test := range []struct {
			name, profile, proofID string
			configBytes            []byte
			wantErr                string
			extraEvents            [][]string
		}{
			{
				name: "unsupported profile", profile: "broken", proofID: "",
				wantErr: "ES staging invariant failed: unsupported supported-local roots profile\n",
			},
			{
				name: "missing profile proof", profile: "service-root-v1", proofID: "",
				wantErr: "ES staging invariant failed: supported-local proof config or roots are mismatched\n",
			},
			{
				name:        "missing staging root",
				configBytes: []byte(`{"execution":{"results_root_dir":"/tmp/only-results"}}`),
				wantErr:     "ES staging invariant failed: execution roots config is invalid\n",
			},
			{
				name:        "missing results root",
				configBytes: []byte(`{"execution":{"staging_root_dir":"/tmp/only-staging"}}`),
				wantErr:     "ES staging invariant failed: execution roots config is invalid\n",
			},
		} {
			t.Run(test.name, func(t *testing.T) {
				t.Parallel()
				f := newLocalStartRulesLauncherFixture(t)
				config := filepath.Join(f.proof, "es.json")
				if test.configBytes != nil {
					writeLocalStartRulesFile(t, config, test.configBytes, 0o600)
				} else {
					f.LocalStartRulesWriteConfig(t, config, map[string]any{"execution": map[string]any{
						"staging_root_dir": filepath.Join(f.proof, "es-staging"),
						"results_root_dir": filepath.Join(f.proof, "es-results"),
					}})
				}
				env := []string{
					"ES_CONFIG=" + config,
					"SUPPORTED_LOCAL_ES_ROOTS_PROFILE=" + test.profile,
					"SUPPORTED_LOCAL_PROOF_DIR=" + f.proof,
					"SUPPORTED_LOCAL_PROOF_ID=" + test.proofID,
				}
				stdout, stderr, code := f.LocalStartRulesRun(t, "05_start_es.sh", env...)
				if code != 1 || stdout != "" || stderr != test.wantErr {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, test.wantErr)
				}
				wantEvents := [][]string{LocalStartRulesParts("docker", "image", "inspect", f.image)}
				if test.profile == "" {
					wantEvents = [][]string{
						LocalStartRulesParts("id", "-u"),
						LocalStartRulesParts("id", "-g"),
						LocalStartRulesParts("docker", "image", "inspect", f.image),
					}
				}
				wantEvents = append(wantEvents, test.extraEvents...)
				f.LocalStartRulesRequireEvents(t, wantEvents...)
			})
		}
		t.Run("profile missing proof dir and wrong config path refused", func(t *testing.T) {
			t.Parallel()
			for _, test := range []struct {
				name       string
				configPath bool
			}{
				{"missing proof dir", false},
				{"wrong config path", true},
			} {
				t.Run(test.name, func(t *testing.T) {
					t.Parallel()
					f := newLocalStartRulesLauncherFixture(t)
					config := filepath.Join(f.proof, "es.json")
					if test.configPath {
						config = filepath.Join(f.workspace, "other-es.json")
					}
					f.LocalStartRulesWriteConfig(t, config, map[string]any{"execution": map[string]any{
						"staging_root_dir": filepath.Join(f.proof, "es-staging"),
						"results_root_dir": filepath.Join(f.proof, "es-results"),
					}})
					proofDir := f.proof
					if !test.configPath {
						proofDir = ""
					}
					stdout, stderr, code := f.LocalStartRulesRun(t, "05_start_es.sh",
						"ES_CONFIG="+config, "SUPPORTED_LOCAL_ES_ROOTS_PROFILE=service-root-v1",
						"SUPPORTED_LOCAL_PROOF_DIR="+proofDir, "SUPPORTED_LOCAL_PROOF_ID=fixture-proof")
					want := "ES staging invariant failed: supported-local proof config or roots are mismatched\n"
					if code != 1 || stdout != "" || stderr != want {
						t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
					}
					f.LocalStartRulesRequireEvents(t, LocalStartRulesParts("docker", "image", "inspect", f.image))
				})
			}
		})
		t.Run("relative and overlapping generic roots refused before creation", func(t *testing.T) {
			t.Parallel()
			for _, test := range []struct {
				name   string
				config func(string, string) map[string]any
				want   string
			}{
				{
					name: "relative staging root",
					config: func(proof, _ string) map[string]any {
						return map[string]any{"execution": map[string]any{
							"staging_root_dir": "relative/staging",
							"results_root_dir": filepath.Join(proof, "es-results"),
						}}
					},
					want: "ES staging invariant failed: execution.staging_root_dir must be absolute: relative/staging\n",
				},
				{
					name: "overlapping results root",
					config: func(proof, _ string) map[string]any {
						return map[string]any{"execution": map[string]any{
							"staging_root_dir": filepath.Join(proof, "es-staging"),
							"results_root_dir": filepath.Join(proof, "es-staging", "inside"),
						}}
					},
					want: "ES staging invariant failed: execution.results_root_dir must be separate from execution.staging_root_dir\n",
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					t.Parallel()
					f := newLocalStartRulesLauncherFixture(t)
					config := filepath.Join(f.proof, "es.json")
					f.LocalStartRulesWriteConfig(t, config, test.config(f.proof, config))
					stdout, stderr, code := f.LocalStartRulesRun(t, "05_start_es.sh", "ES_CONFIG="+config)
					if code != 1 || stdout != "" || stderr != test.want {
						t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, test.want)
					}
					f.LocalStartRulesRequireEvents(t,
						LocalStartRulesParts("id", "-u"),
						LocalStartRulesParts("id", "-g"),
						LocalStartRulesParts("docker", "image", "inspect", f.image),
					)
					if test.name == "relative staging root" {
						if _, err := os.Lstat(filepath.Join(f.workspace, "relative")); !os.IsNotExist(err) {
							t.Fatalf("refused launcher created relative staging root: %v", err)
						}
					}
					if test.name == "overlapping results root" {
						if _, err := os.Lstat(filepath.Join(f.proof, "es-staging")); !os.IsNotExist(err) {
							t.Fatalf("refused launcher created overlapping root: %v", err)
						}
					}
				})
			}
		})
		t.Run("profile root helper refusal stops before host check", func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			config := filepath.Join(f.proof, "es.json")
			f.LocalStartRulesWriteConfig(t, config, map[string]any{"execution": map[string]any{
				"staging_root_dir": filepath.Join(f.proof, "es-staging"),
				"results_root_dir": filepath.Join(f.proof, "es-results"),
			}})
			stdout, stderr, code := f.LocalStartRulesRun(t, "05_start_es.sh",
				"ES_CONFIG="+config, "SUPPORTED_LOCAL_ES_ROOTS_PROFILE=service-root-v1",
				"SUPPORTED_LOCAL_PROOF_DIR="+f.proof, "SUPPORTED_LOCAL_PROOF_ID=fixture-proof",
				"L_ROOT_REFUSE=roots failed")
			want := "ES staging invariant failed: supported-local root owner, mode, or identity is invalid\n"
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
			}
			rootsHelper := filepath.Join(f.repo, "scripts", "internal", "supported_local_execution_roots.py")
			f.LocalStartRulesRequireEvents(t,
				LocalStartRulesParts("docker", "image", "inspect", f.image),
				LocalStartRulesParts("python", "-I", "-X", "utf8", rootsHelper, "check", f.proof, "fixture-proof", config),
			)
		})
		t.Run("profile launch has no id and no container user", func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			config := filepath.Join(f.proof, "es.json")
			state := filepath.Join(f.proof, "es state")
			f.LocalStartRulesWriteConfig(t, config, map[string]any{
				"state": map[string]any{"dir": state},
				"execution": map[string]any{
					"staging_root_dir": filepath.Join(f.proof, "es-staging"),
					"results_root_dir": filepath.Join(f.proof, "es-results"),
				},
			})
			stdout, stderr, code := f.LocalStartRulesRun(t, "05_start_es.sh",
				"ES_CONFIG="+config, "SUPPORTED_LOCAL_ES_ROOTS_PROFILE=service-root-v1",
				"SUPPORTED_LOCAL_PROOF_DIR="+f.proof, "SUPPORTED_LOCAL_PROOF_ID=fixture-proof")
			name := LocalStartRulesContainerName(f.bringupDir, "es")
			specs := LocalStartRulesSorted(
				LocalStartRulesRW(filepath.Join(f.proof, "es-results")),
				LocalStartRulesRW(filepath.Join(f.proof, "es-staging")),
				LocalStartRulesRW(state),
				LocalStartRulesRO(config),
			)
			dockerRun := LocalStartRulesRunArgs(name, "", specs, f.image, "/usr/local/bin/es", config)
			fullRun := append([]string{"docker"}, dockerRun...)
			wantStdout := printLocalStartRulesLine(t, fullRun...)
			if code != 0 || stdout != wantStdout || stderr != "" {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 and stdout %q", code, stdout, stderr, wantStdout)
			}
			rootsHelper := filepath.Join(f.repo, "scripts", "internal", "supported_local_execution_roots.py")
			checker := filepath.Join(f.repo, "scripts", "internal", "service_paths_host_check.py")
			wantEvents := [][]string{
				LocalStartRulesParts("docker", "image", "inspect", f.image),
				LocalStartRulesParts("python", "-I", "-X", "utf8", rootsHelper, "check", f.proof, "fixture-proof", config),
				LocalStartRulesParts("sudo", "-n", "true"),
				LocalStartRulesParts("python", "-I", "-X", "utf8", checker, "es", config, "0", strconv.Itoa(os.Geteuid())),
				LocalStartRulesParts("docker", "rm", "-f", name),
				append([]string{"docker"}, dockerRun...),
			}
			f.LocalStartRulesRequireEvents(t, wantEvents...)
			f.LocalStartRulesRequireRunPwd(t, f.repo)
			for _, root := range []string{"es-staging", "es-results"} {
				if _, err := os.Lstat(filepath.Join(f.proof, root)); !os.IsNotExist(err) {
					t.Fatalf("profile launch created root %s: %v", root, err)
				}
			}
		})
	})
}

// TestLocalStartRulesServiceLauncherSignalTraps holds the TERM and HUP traps
// of scripts/02_start_ars.sh while its storage check runs: a signal to the
// launcher's process group ends the launcher with 143 or 129 after the check
// stops, before the passed-check file or any container start.
func TestLocalStartRulesServiceLauncherSignalTraps(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		signal syscall.Signal
		want   int
	}{
		{"SIGTERM", syscall.SIGTERM, 143},
		{"SIGHUP", syscall.SIGHUP, 129},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			launch := newLocalStartRulesServiceLaunch(t, "ars")
			started := filepath.Join(launch.f.workspace, "started")
			passed := filepath.Join(launch.f.workspace, "passed")
			command := exec.Command("/bin/bash", filepath.Join(launch.f.repo, "scripts", "02_start_ars.sh"))
			command.Dir = launch.f.workspace
			command.Env = launch.f.LocalStartRulesEnv(t,
				"ARS_CONFIG="+launch.config, "L_ARS_SLEEP_FILE="+started,
				"ARS_STORAGE_CHECK_PASSED_FILE="+passed)
			command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			var output bytes.Buffer
			command.Stdout = &output
			command.Stderr = &output
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			finished := make(chan error, 1)
			go func() { finished <- command.Wait() }()
			deadline := time.Now().Add(60 * time.Second)
			for {
				if _, err := os.Stat(started); err == nil {
					break
				}
				if time.Now().After(deadline) {
					_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
					<-finished
					t.Fatalf("the ARS storage check did not start: %s", output.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := syscall.Kill(-command.Process.Pid, test.signal); err != nil {
				_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
				<-finished
				t.Fatal(err)
			}
			select {
			case <-finished:
			case <-time.After(60 * time.Second):
				_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
				<-finished
				t.Fatalf("the signalled launcher did not end: %s", output.String())
			}
			if got := command.ProcessState.ExitCode(); got != test.want {
				t.Fatalf("launcher exit = %d, want %d: %s", got, test.want, output.String())
			}
			launch.f.LocalStartRulesRequireEvents(t, launch.events[:6]...)
			if _, err := os.Lstat(passed); !os.IsNotExist(err) {
				t.Fatalf("signalled launcher created the passed-check file: %v", err)
			}
			if _, err := os.Lstat(launch.f.runPwd); !os.IsNotExist(err) {
				t.Fatalf("signalled launcher started a container: %v", err)
			}
		})
	}
}

// TestLocalStartRulesServiceLauncherExecReplacesShell holds that the ARS, EGS,
// AGS, ES and Nomad launchers exec their last command: the started command
// keeps the launcher's process ID, so signals and exit statuses go to it
// directly.
func TestLocalStartRulesServiceLauncherExecReplacesShell(t *testing.T) {
	t.Parallel()
	for _, service := range []struct{ name, label string }{
		{"egs", "EGS"},
		{"ags", "AGS"},
		{"es", "ES"},
	} {
		t.Run(service.label, func(t *testing.T) {
			t.Parallel()
			launch := newLocalStartRulesServiceLaunch(t, service.name)
			envVar := strings.ToUpper(service.name) + "_CONFIG"
			pidFile := filepath.Join(launch.f.workspace, "run-pid")
			command := exec.Command("/bin/bash", filepath.Join(launch.f.repo, "scripts", launch.script))
			command.Dir = launch.f.workspace
			command.Env = launch.f.LocalStartRulesEnv(t, envVar+"="+launch.config, "L_RUN_PID="+pidFile)
			var output bytes.Buffer
			command.Stdout = &output
			command.Stderr = &output
			if err := command.Run(); err != nil {
				t.Fatalf("the %s launcher failed: %v: %s", service.label, err, output.String())
			}
			data, err := os.ReadFile(pidFile)
			if err != nil {
				t.Fatal(err)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil {
				t.Fatal(err)
			}
			if pid != command.Process.Pid {
				t.Fatalf("%s docker run PID = %d, want the launcher PID %d", service.label, pid, command.Process.Pid)
			}
		})
	}
	t.Run("ARS", func(t *testing.T) {
		t.Parallel()
		launch := newLocalStartRulesServiceLaunch(t, "ars")
		pidFile := filepath.Join(launch.f.workspace, "run-pid")
		command := exec.Command("/bin/bash", filepath.Join(launch.f.repo, "scripts", "02_start_ars.sh"))
		command.Dir = launch.f.workspace
		command.Env = launch.f.LocalStartRulesEnv(t,
			"ARS_CONFIG="+launch.config, "L_RUN_PID="+pidFile)
		var output bytes.Buffer
		command.Stdout = &output
		command.Stderr = &output
		if err := command.Run(); err != nil {
			t.Fatalf("the ARS launcher failed: %v: %s", err, output.String())
		}
		data, err := os.ReadFile(pidFile)
		if err != nil {
			t.Fatal(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		if pid != command.Process.Pid {
			t.Fatalf("docker run PID = %d, want the launcher PID %d", pid, command.Process.Pid)
		}
	})
	t.Run("Nomad", func(t *testing.T) {
		t.Parallel()
		f := newLocalStartRulesLauncherFixture(t)
		config := filepath.Join(f.proof, "nomad.hcl")
		writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o600)
		pidFile := filepath.Join(f.workspace, "nomad-pid")
		command := exec.Command("/bin/bash", filepath.Join(f.repo, "scripts", "06_start_nomad.sh"))
		command.Dir = f.workspace
		command.Env = f.LocalStartRulesEnv(t,
			"NOMAD_CONFIG="+config, "L_NOMAD_PID="+pidFile)
		var output bytes.Buffer
		command.Stdout = &output
		command.Stderr = &output
		if err := command.Run(); err != nil {
			t.Fatalf("the Nomad launcher failed: %v: %s", err, output.String())
		}
		data, err := os.ReadFile(pidFile)
		if err != nil {
			t.Fatal(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		if pid != command.Process.Pid {
			t.Fatalf("nomad PID = %d, want the launcher PID %d", pid, command.Process.Pid)
		}
	})
}

// TestLocalStartRulesNomadStartScript holds scripts/06_start_nomad.sh: its
// config guard, the exact nomad argv with and without the override, the
// override file and its diagnostic line, the notification of a leading zero
// and the maximum and refusal of zero, ten digits and non-digits before any
// directory or file is made, the default and custom BRINGUP_DIR including a
// space, and the nomad exit code.
func TestLocalStartRulesNomadStartScript(t *testing.T) {
	t.Parallel()
	const script = "06_start_nomad.sh"
	t.Run("missing config variable and file", func(t *testing.T) {
		t.Parallel()
		for _, test := range []struct {
			name, value, want string
		}{
			{"missing variable", "", "NOMAD_CONFIG is required\n"},
			{"missing file", "missing.hcl", "NOMAD_CONFIG must point to a readable file: missing.hcl\n"},
		} {
			t.Run(test.name, func(t *testing.T) {
				t.Parallel()
				f := newLocalStartRulesLauncherFixture(t)
				stdout, stderr, code := f.LocalStartRulesRun(t, script, "NOMAD_CONFIG="+test.value)
				if code != 1 || stdout != "" || stderr != test.want {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, test.want)
				}
				f.LocalStartRulesRequireEvents(t)
			})
		}
		if os.Geteuid() != 0 {
			t.Run("unreadable file", func(t *testing.T) {
				t.Parallel()
				f := newLocalStartRulesLauncherFixture(t)
				config := filepath.Join(f.proof, "nomad.hcl")
				writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o000)
				stdout, stderr, code := f.LocalStartRulesRun(t, script, "NOMAD_CONFIG="+config)
				want := "NOMAD_CONFIG must point to a readable file: " + config + "\n"
				if code != 1 || stdout != "" || stderr != want {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
				}
				f.LocalStartRulesRequireEvents(t)
			})
		}
	})
	t.Run("no override runs nomad with one config", func(t *testing.T) {
		t.Parallel()
		f := newLocalStartRulesLauncherFixture(t)
		config := filepath.Join(f.proof, "nomad.hcl")
		writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o600)
		stdout, stderr, code := f.LocalStartRulesRun(t, script, "NOMAD_CONFIG="+config)
		wantArgs := []string{"nomad", "agent", "-config=" + config}
		wantStdout := printLocalStartRulesLine(t, wantArgs...)
		if code != 0 || stdout != wantStdout || stderr != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 and stdout %q", code, stdout, stderr, wantStdout)
		}
		f.LocalStartRulesRequireEvents(t, wantArgs)
		if _, err := os.Lstat(f.bringupDir); !os.IsNotExist(err) {
			t.Fatalf("a run without an override created BRINGUP_DIR: %v", err)
		}
	})
	for _, test := range []struct {
		name, value, wantValue string
	}{
		{"leading zero and space in BRINGUP_DIR", "0010", "10"},
		{"unit", "1", "1"},
		{"largest accepted value", "999999999", "999999999"},
	} {
		t.Run("override "+test.name, func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			config := filepath.Join(f.proof, "nomad.hcl")
			writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o600)
			overrideDir := filepath.Join(f.bringupDir, "nested override")
			overridePath := filepath.Join(overrideDir, "nomad-client-overrides.hcl")
			stdout, stderr, code := f.LocalStartRulesRun(t, script,
				"NOMAD_CONFIG="+config, "NOMAD_CLIENT_CPU_TOTAL_COMPUTE="+test.value,
				"BRINGUP_DIR="+overrideDir)
			wantArgs := []string{"nomad", "agent", "-config=" + config, "-config=" + overridePath}
			wantStdout := printLocalStartRulesLine(t, wantArgs...)
			wantStderr := "nomad override: cpu_total_compute=" + test.wantValue +
				" (temporary bounded slice-0 override; this host is not naturally self-schedulable)\n"
			if code != 0 || stdout != wantStdout || stderr != wantStderr {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0, stdout %q, stderr %q", code, stdout, stderr, wantStdout, wantStderr)
			}
			f.LocalStartRulesRequireEvents(t, wantArgs)
			override, err := os.ReadFile(overridePath)
			if err != nil {
				t.Fatal(err)
			}
			wantOverride := "client {\n  cpu_total_compute = " + test.wantValue + "\n}\n"
			if string(override) != wantOverride {
				t.Fatalf("override file = %q, want %q", override, wantOverride)
			}
		})
	}
	t.Run("override uses the working directory when BRINGUP_DIR is blank", func(t *testing.T) {
		t.Parallel()
		f := newLocalStartRulesLauncherFixture(t)
		config := filepath.Join(f.proof, "nomad.hcl")
		writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o600)
		overridePath := filepath.Join(f.workspace, ".tmp", "bringup", "nomad-client-overrides.hcl")
		stdout, stderr, code := f.LocalStartRulesRun(t, script,
			"NOMAD_CONFIG="+config, "NOMAD_CLIENT_CPU_TOTAL_COMPUTE=8", "BRINGUP_DIR=")
		wantArgs := []string{"nomad", "agent", "-config=" + config, "-config=" + overridePath}
		wantStdout := printLocalStartRulesLine(t, wantArgs...)
		if code != 0 || stdout != wantStdout || stderr == "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 and stdout %q", code, stdout, stderr, wantStdout)
		}
		f.LocalStartRulesRequireEvents(t, wantArgs)
		override, err := os.ReadFile(overridePath)
		if err != nil {
			t.Fatal(err)
		}
		wantOverride := "client {\n  cpu_total_compute = 8\n}\n"
		if string(override) != wantOverride {
			t.Fatalf("override file = %q, want %q", override, wantOverride)
		}
	})
	t.Run("override truncates a preexisting file", func(t *testing.T) {
		t.Parallel()
		f := newLocalStartRulesLauncherFixture(t)
		config := filepath.Join(f.proof, "nomad.hcl")
		writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o600)
		overrideDir := filepath.Join(f.bringupDir, "stale")
		if err := os.MkdirAll(overrideDir, 0o755); err != nil {
			t.Fatal(err)
		}
		overridePath := filepath.Join(overrideDir, "nomad-client-overrides.hcl")
		writeLocalStartRulesFile(t, overridePath, []byte("stale content\n"), 0o600)
		stdout, stderr, code := f.LocalStartRulesRun(t, script,
			"NOMAD_CONFIG="+config, "NOMAD_CLIENT_CPU_TOTAL_COMPUTE=8", "BRINGUP_DIR="+overrideDir)
		wantArgs := []string{"nomad", "agent", "-config=" + config, "-config=" + overridePath}
		wantStdout := printLocalStartRulesLine(t, wantArgs...)
		wantStderr := "nomad override: cpu_total_compute=8 (temporary bounded slice-0 override; this host is not naturally self-schedulable)\n"
		if code != 0 || stdout != wantStdout || stderr != wantStderr {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 and stdout %q", code, stdout, stderr, wantStdout)
		}
		f.LocalStartRulesRequireEvents(t, wantArgs)
		override, err := os.ReadFile(overridePath)
		if err != nil {
			t.Fatal(err)
		}
		wantOverride := "client {\n  cpu_total_compute = 8\n}\n"
		if string(override) != wantOverride {
			t.Fatalf("override file = %q, want %q", override, wantOverride)
		}
	})
	for _, value := range []string{"0", "00", "-1", "1e3", "1000000000", "\u0663"} {
		t.Run("refused override "+value, func(t *testing.T) {
			t.Parallel()
			f := newLocalStartRulesLauncherFixture(t)
			config := filepath.Join(f.proof, "nomad.hcl")
			writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o600)
			stdout, stderr, code := f.LocalStartRulesRun(t, script,
				"NOMAD_CONFIG="+config, "NOMAD_CLIENT_CPU_TOTAL_COMPUTE="+value)
			want := "NOMAD_CLIENT_CPU_TOTAL_COMPUTE must be a positive integer when set\n"
			if code != 1 || stdout != "" || stderr != want {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 and %q", code, stdout, stderr, want)
			}
			f.LocalStartRulesRequireEvents(t)
			if _, err := os.Lstat(f.bringupDir); !os.IsNotExist(err) {
				t.Fatalf("a refused override created BRINGUP_DIR: %v", err)
			}
		})
	}
	t.Run("nomad exit code propagates", func(t *testing.T) {
		t.Parallel()
		f := newLocalStartRulesLauncherFixture(t)
		config := filepath.Join(f.proof, "nomad.hcl")
		writeLocalStartRulesFile(t, config, []byte("agent {}\n"), 0o600)
		stdout, stderr, code := f.LocalStartRulesRun(t, script, "NOMAD_CONFIG="+config, "L_NOMAD_EXIT=23")
		wantArgs := []string{"nomad", "agent", "-config=" + config}
		wantStdout := printLocalStartRulesLine(t, wantArgs...)
		if code != 23 || stdout != wantStdout || stderr != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 23 and stdout %q", code, stdout, stderr, wantStdout)
		}
		f.LocalStartRulesRequireEvents(t, wantArgs)
	})
}
