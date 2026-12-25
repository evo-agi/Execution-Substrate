package scripts_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	agsconfig "execution-substrate/ags/config"
	arsconfig "execution-substrate/ars/config"
	egsconfig "execution-substrate/egs/config"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/testutil"
)

// The ES binary deployment runs the config checks of ES, AGS and EGS, built
// from the same tree as the binaries it installs, before it installs
// anything (scripts/internal/remote_alpha_deploy_es_binaries.sh). Each check
// is a thin wrapper around its service's config.Load and CheckTrustedPaths,
// as esconfigcheck is.

const agsConfigCheckMainBody = `{
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: agsconfigcheck <absolute path to ags.json>")
		os.Exit(2)
	}
	cfg, err := config.Load(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ags config refused: %v\n", err)
		os.Exit(1)
	}
	if err := cfg.CheckTrustedPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "ags config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ags config accepted")
}`

const egsConfigCheckMainBody = `{
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: egsconfigcheck <absolute path to egs.json>")
		os.Exit(2)
	}
	cfg, err := config.Load(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "egs config refused: %v\n", err)
		os.Exit(1)
	}
	if err := cfg.CheckTrustedPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "egs config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("egs config accepted")
}`

// The service upgrade (scripts/remote_alpha_upgrade_service.sh) runs ARS's
// config check, and AGS's and EGS's too.
const arsConfigCheckMainBody = `{
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: arsconfigcheck <absolute path to ars.json>")
		os.Exit(2)
	}
	cfg, err := config.Load(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
		os.Exit(1)
	}
	if os.Getenv("ARS_CONFIG_CHECK_RUNTIME_DIR_MADE") == "1" {
		if err := cfg.CheckTrustedPathsWithRuntimeDirMadeAtStart(); err != nil {
			fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
			os.Exit(1)
		}
	} else if err := cfg.CheckTrustedPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ars config accepted")
}`

// TestServiceConfigChecksOnlyCallConfigLoad holds arsconfigcheck,
// agsconfigcheck and egsconfigcheck to the rules esconfigcheck follows: if
// one grew checks of its own, the deployment or the upgrade could pass a
// config its service refuses, or stop on one it accepts.
func TestServiceConfigChecksOnlyCallConfigLoad(t *testing.T) {
	requireThinConfigCheck(t, "arsconfigcheck", "scripts/internal/arsconfigcheck/main.go", "execution-substrate/ars/config", arsConfigCheckMainBody)
	requireThinConfigCheck(t, "agsconfigcheck", "scripts/internal/agsconfigcheck/main.go", "execution-substrate/ags/config", agsConfigCheckMainBody)
	requireThinConfigCheck(t, "egsconfigcheck", "scripts/internal/egsconfigcheck/main.go", "execution-substrate/egs/config", egsConfigCheckMainBody)
}

// withLocalPaths replaces every absolute path in doc with a file or folder
// of its own under a private folder of the test, so that the check's
// parent-folder rule passes on the example's shape, and returns doc.
func withLocalPaths(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	return localPathsIn(t, doc, base)
}

// localPathsIn is withLocalPaths under base.
func localPathsIn(t *testing.T, doc map[string]any, base string) map[string]any {
	t.Helper()
	var place func(prefix string, value any) any
	place = func(prefix string, value any) any {
		switch value := value.(type) {
		case map[string]any:
			for key, child := range value {
				value[key] = place(strings.TrimPrefix(prefix+"."+key, "."), child)
			}
		case []any:
			for i, child := range value {
				value[i] = place(fmt.Sprintf("%s.%d", prefix, i), child)
			}
		case string:
			if !strings.HasPrefix(value, "/") {
				return value
			}
			folder := filepath.Join(base, prefix)
			if err := os.MkdirAll(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(folder, "path")
			if strings.HasSuffix(prefix, "_dir") || strings.HasSuffix(prefix, ".dir") {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		return value
	}
	placed := place("", doc).(map[string]any)
	return placed
}

// writeLocalConfig writes the service's example config, with fresh signing
// keys and every absolute path replaced by a file or folder under base, to a
// config file of its own, and returns the config file's path and base.
func writeLocalConfig(t *testing.T, service string) (string, string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(testutil.Read(t, ".examples/config/"+service+".json")), &doc); err != nil {
		t.Fatal(err)
	}
	if service != "ars" {
		doc = testutil.WithFreshSigningKeys(t, doc)
	}
	doc = localPathsIn(t, doc, base)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), service+".json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, base
}

// trustedPathsOf loads the config at path with the service's own loader and
// returns the paths it trusts.
func trustedPathsOf(t *testing.T, service, path string) []pathtrust.Path {
	t.Helper()
	loadErr := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("load the %s config: %v", service, err)
		}
	}
	switch service {
	case "ars":
		cfg, err := arsconfig.Load(path)
		loadErr(err)
		return cfg.TrustedPaths()
	case "ags":
		cfg, err := agsconfig.Load(path)
		loadErr(err)
		return cfg.TrustedPaths()
	case "egs":
		cfg, err := egsconfig.Load(path)
		loadErr(err)
		return cfg.TrustedPaths()
	case "es":
		cfg, err := esconfig.Load(path)
		loadErr(err)
		return cfg.TrustedPaths()
	}
	t.Fatalf("unknown service %q", service)
	return nil
}

// treeOf lists each path below root with its mode and size.
func treeOf(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		tree[rel] = fmt.Sprintf("%v %d", info.Mode(), info.Size())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// TestAGSAndEGSConfigChecksAgreeWithConfigLoad runs each built check on its
// example with fresh keys and on configs config.Load refuses, among them the
// example with the repository's published keys and a copy others can read,
// and requires the check's answer and reason to be config.Load's own.
func TestAGSAndEGSConfigChecksAgreeWithConfigLoad(t *testing.T) {
	for _, svc := range []struct {
		name string
		load func(string) error
	}{
		{"ags", func(path string) error { _, err := agsconfig.Load(path); return err }},
		{"egs", func(path string) error { _, err := egsconfig.Load(path); return err }},
	} {
		t.Run(svc.name, func(t *testing.T) {
			helper := buildConfigCheck(t, svc.name+"configcheck")
			published := testutil.Read(t, ".examples/config/"+svc.name+".json")
			var fresh map[string]any
			if err := json.Unmarshal([]byte(published), &fresh); err != nil {
				t.Fatal(err)
			}
			example, err := json.MarshalIndent(withLocalPaths(t, testutil.WithFreshSigningKeys(t, fresh)), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			mutate := func(edit func(map[string]any)) []byte {
				var doc map[string]any
				if err := json.Unmarshal(example, &doc); err != nil {
					t.Fatal(err)
				}
				edit(doc)
				out, err := json.MarshalIndent(doc, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			signer := func(doc map[string]any) map[string]any { return doc["signer"].(map[string]any) }
			cases := []configCheckCase{
				{"example with fresh keys", example, 0o600},
				{"example with fresh keys, group-readable", example, 0o640},
				{"unknown field", mutate(func(d map[string]any) { d["extra"] = true }), 0o600},
				{"trailing data", append(append([]byte{}, example...), []byte("{}")...), 0o600},
				{"a known signing key", mutate(func(d map[string]any) {
					signer(d)["private_key_hex"] = strings.Repeat("07", 32)
				}), 0o600},
				{"readable by others", example, 0o644},
				// A box still on the repository's published keys is refused
				// here, so the deployment stops until its keys are rotated.
				{"published signing keys", []byte(published), 0o600},
			}
			requireConfigCheckAgrees(t, svc.name, helper, svc.load, cases, 2)
		})
	}
}

// TestARSConfigCheckAgreesWithConfigLoad does for arsconfigcheck what
// TestAGSAndEGSConfigChecksAgreeWithConfigLoad does for the other two. ARS
// holds no key, so its config.Load reads no key and no file mode.
func TestARSConfigCheckAgreesWithConfigLoad(t *testing.T) {
	helper := buildConfigCheck(t, "arsconfigcheck")
	published := testutil.Read(t, ".examples/config/ars.json")
	var fresh map[string]any
	if err := json.Unmarshal([]byte(published), &fresh); err != nil {
		t.Fatal(err)
	}
	doc, err := json.MarshalIndent(withLocalPaths(t, fresh), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	example := string(doc)
	mutate := func(edit func(map[string]any)) []byte {
		var doc map[string]any
		if err := json.Unmarshal([]byte(example), &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	requireConfigCheckAgrees(t, "ars", helper, func(path string) error { _, err := arsconfig.Load(path); return err }, []configCheckCase{
		{"example", []byte(example), 0o600},
		{"example, readable by others", []byte(example), 0o644},
		{"unknown field", mutate(func(d map[string]any) { d["extra"] = true }), 0o600},
		{"trailing data", []byte(example + "{}"), 0o600},
		{"no runtime directory", mutate(func(d map[string]any) { d["storage"].(map[string]any)["runtime_dir"] = "" }), 0o600},
		{"an entry with one path segment", mutate(func(d map[string]any) {
			d["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = []any{"operator"}
		}), 0o600},
	}, 2)
}

type configCheckCase struct {
	name string
	data []byte
	mode os.FileMode
}

// requireConfigCheckAgrees runs the built check on each case and requires its
// answer and reason to be those of the service's config.Load, which must
// accept as many of the cases as accepted says.
func requireConfigCheckAgrees(t *testing.T, service, helper string, load func(string) error, cases []configCheckCase, accepted int) {
	t.Helper()
	got := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), service+".json")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			loadErr := load(path)
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(helper, path)
			cmd.Dir = t.TempDir()
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			runErr := cmd.Run()
			if loadErr == nil {
				got++
				if runErr != nil || stdout.String() != service+" config accepted\n" || stderr.Len() != 0 {
					t.Fatalf("config.Load accepts it but the check said %v, stdout %q, stderr %q", runErr, stdout.String(), stderr.String())
				}
				return
			}
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("config.Load refuses it (%v) but the check exited with %v", loadErr, runErr)
			}
			if want := service + " config refused: " + loadErr.Error() + "\n"; stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("the check said stdout %q, stderr %q; want stderr %q", stdout.String(), stderr.String(), want)
			}
		})
	}
	if got != accepted {
		t.Fatalf("config.Load accepted %d of the cases, want %d", got, accepted)
	}
}

const arsRuntimeDirAdvice = "; if an ARS ran since the host started, reboot the host before you make a new runtime directory or name another one"

func runConfigCheckProgram(t *testing.T, helper, configPath string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(helper, configPath)
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run %s: %v", helper, err)
	}
	return stdout.String(), stderr.String(), exitErr.ExitCode()
}

// TestConfigChecksRefuseAFolderTheirGroupOrOthersCanWrite runs each service's
// config check, built from this tree, on a config whose trusted paths exist
// and then makes the folder above each path writable by its group alone or by
// others alone. The check must refuse with the words the service uses, name
// the folder, and say nothing on standard output.
func TestConfigChecksRefuseAFolderTheirGroupOrOthersCanWrite(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "")
	for _, service := range []string{"ars", "ags", "egs", "es"} {
		t.Run(service, func(t *testing.T) {
			helper := buildConfigCheck(t, service+"configcheck")
			path, _ := writeLocalConfig(t, service)
			paths := trustedPathsOf(t, service, path)
			for _, trusted := range paths {
				if trusted.Name == "the folder of storage.index_file" {
					continue // its folder is storage.index_file's parent, tested there
				}
				for _, tc := range []struct {
					name string
					mode fs.FileMode
				}{
					{"group-writable", 0o775},
					{"others-writable", 0o757},
				} {
					t.Run(trusted.Name+"/"+tc.name, func(t *testing.T) {
						folder := filepath.Dir(trusted.Value)
						if err := os.Chmod(folder, tc.mode); err != nil {
							t.Fatal(err)
						}
						defer func() {
							if err := os.Chmod(folder, 0o755); err != nil {
								t.Fatal(err)
							}
						}()
						stdout, stderr, code := runConfigCheckProgram(t, helper, path)
						want := fmt.Sprintf("%s, above %s, has mode %04o: its group and others must not write it",
							folder, trusted.Name, tc.mode)
						if trusted.Name == arsconfig.RuntimeDirPath {
							want += arsRuntimeDirAdvice
						}
						want = service + " config refused: " + want + "\n"
						if code != 1 || stdout != "" || stderr != want {
							t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", code, stdout, stderr, want)
						}
					})
				}
			}
		})
	}
}

// TestConfigChecksRefuseAFolderOfAnotherUser gives the folder above each
// trusted path to another account. Making that folder needs root, so the
// test runs itself as root where passwordless sudo is there, and skips with
// that reason otherwise.
func TestConfigChecksRefuseAFolderOfAnotherUser(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	t.Setenv("SSL_CERT_FILE", "")
	for _, service := range []string{"ars", "ags", "egs", "es"} {
		t.Run(service, func(t *testing.T) {
			helper := buildConfigCheck(t, service+"configcheck")
			path, _ := writeLocalConfig(t, service)
			paths := trustedPathsOf(t, service, path)
			for _, trusted := range paths {
				if trusted.Name == "the folder of storage.index_file" {
					continue
				}
				t.Run(trusted.Name, func(t *testing.T) {
					folder := filepath.Dir(trusted.Value)
					other := os.Geteuid() + 1
					if err := os.Lchown(folder, other, -1); err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := os.Lchown(folder, os.Geteuid(), -1); err != nil {
							t.Fatal(err)
						}
					}()
					stdout, stderr, code := runConfigCheckProgram(t, helper, path)
					want := fmt.Sprintf("%s, above %s, belongs to user %d: every folder above it must belong to root or to %s's user %d",
						folder, trusted.Name, other, strings.ToUpper(service), os.Geteuid())
					if trusted.Name == arsconfig.RuntimeDirPath {
						want += arsRuntimeDirAdvice
					}
					want = service + " config refused: " + want + "\n"
					if code != 1 || stdout != "" || stderr != want {
						t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", code, stdout, stderr, want)
					}
				})
			}
			t.Run("another group alone is accepted", func(t *testing.T) {
				var key pathtrust.Path
				for _, trusted := range paths {
					if trusted.Name == "tls.key_file" {
						key = trusted
					}
				}
				if key.Value == "" {
					t.Fatal("the config trusts no tls.key_file")
				}
				folder := filepath.Dir(key.Value)
				other := os.Getegid() + 1
				if err := os.Lchown(folder, -1, other); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Lchown(folder, -1, os.Getegid()); err != nil {
						t.Fatal(err)
					}
				}()
				stdout, stderr, code := runConfigCheckProgram(t, helper, path)
				if code != 0 || stdout != service+" config accepted\n" || stderr != "" {
					t.Fatalf("exit %d, stdout %q, stderr %q; want accepted", code, stdout, stderr)
				}
			})
		})
	}
}

// TestConfigChecksLookAtMissingFoldersWithoutMakingThem gives each service a
// missing folder on the way to a trusted path. A service that does not make
// it refuses it, so the check refuses with the service's words; a folder ES
// makes at its start is accepted. Neither check makes the folder or changes
// anything else.
func TestConfigChecksLookAtMissingFoldersWithoutMakingThem(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "")
	for _, tc := range []struct {
		service  string
		pathName string
		remove   bool // remove the path itself instead of the folder above it
		accepted bool
	}{
		{"ars", "tls.key_file", false, false},
		{"ags", "tls.key_file", false, false},
		{"egs", "tls.key_file", false, false},
		{"es", "execution.staging_root_dir", true, true},
		{"es", "tls.key_file", false, false},
	} {
		t.Run(tc.service+"/"+tc.pathName, func(t *testing.T) {
			helper := buildConfigCheck(t, tc.service+"configcheck")
			path, base := writeLocalConfig(t, tc.service)
			var target pathtrust.Path
			for _, trusted := range trustedPathsOf(t, tc.service, path) {
				if trusted.Name == tc.pathName {
					target = trusted
				}
			}
			if target.Value == "" {
				t.Fatalf("the config trusts no %s", tc.pathName)
			}
			missing := filepath.Dir(target.Value)
			if tc.remove {
				missing = target.Value
			}
			if err := os.RemoveAll(missing); err != nil {
				t.Fatal(err)
			}
			before := treeOf(t, base)
			stdout, stderr, code := runConfigCheckProgram(t, helper, path)
			if tc.accepted {
				if code != 0 || stdout != tc.service+" config accepted\n" || stderr != "" {
					t.Fatalf("exit %d, stdout %q, stderr %q; want accepted", code, stdout, stderr)
				}
			} else {
				want := fmt.Sprintf("%s config refused: check %s: lstat %s: no such file or directory\n",
					tc.service, target.Name, target.Value)
				if code != 1 || stdout != "" || stderr != want {
					t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", code, stdout, stderr, want)
				}
			}
			if _, err := os.Lstat(missing); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the check made %s: %v", missing, err)
			}
			after := treeOf(t, base)
			if fmt.Sprint(after) != fmt.Sprint(before) {
				t.Fatalf("the check changed the tree:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

// TestESConfigCheckChecksTheCABundleFileFromItsEnvironment holds ES's
// check to the CA file that SSL_CERT_FILE names when the config is checked,
// as it holds the other paths that exist only in some configurations.
func TestESConfigCheckChecksTheCABundleFileFromItsEnvironment(t *testing.T) {
	helper := buildConfigCheck(t, "esconfigcheck")
	path, base := writeLocalConfig(t, "es")
	folder := filepath.Join(base, "ca")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(folder, "bundle.pem")
	if err := os.WriteFile(ca, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", ca)
	if err := os.Chmod(folder, 0o775); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runConfigCheckProgram(t, helper, path)
	want := fmt.Sprintf("es config refused: %s, above environment variable SSL_CERT_FILE, "+
		"has mode 0775: its group and others must not write it\n", folder)
	if code != 1 || stdout != "" || stderr != want {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", code, stdout, stderr, want)
	}
}

type deploymentConfigFixture struct {
	paths       map[string]string
	keyFolders  map[string]string
	configBytes map[string][]byte
}

// writeDeploymentConfigs writes the full example config of ES, AGS and EGS
// next to the fixture's es.json, with fresh signing keys and every absolute
// path replaced by a file or folder of the test.
func writeDeploymentConfigs(t *testing.T, fixture esBinaryDeploymentFixture) deploymentConfigFixture {
	t.Helper()
	result := deploymentConfigFixture{
		paths: map[string]string{
			"es":  fixture.ConfigPath,
			"ags": filepath.Join(filepath.Dir(fixture.ConfigPath), "ags.json"),
			"egs": filepath.Join(filepath.Dir(fixture.ConfigPath), "egs.json"),
		},
		keyFolders:  map[string]string{},
		configBytes: map[string][]byte{},
	}
	for _, service := range []string{"es", "ags", "egs"} {
		base, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(base, 0o755); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(testutil.Read(t, ".examples/config/"+service+".json")), &doc); err != nil {
			t.Fatal(err)
		}
		doc = localPathsIn(t, testutil.WithFreshSigningKeys(t, doc), base)
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, '\n')
		if err := os.WriteFile(result.paths[service], data, 0o640); err != nil {
			t.Fatal(err)
		}
		result.configBytes[service] = data
		key, ok := doc["tls"].(map[string]any)["key_file"].(string)
		if !ok || key == "" {
			t.Fatalf("%s: the config has no tls.key_file", service)
		}
		result.keyFolders[service] = filepath.Dir(key)
	}
	return result
}

func installDeploymentConfigCheckers(t *testing.T, fixture esBinaryDeploymentFixture, checkers map[string][]byte) {
	t.Helper()
	for name, data := range checkers {
		if err := os.WriteFile(filepath.Join(fixture.PayloadDir, name), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rewriteESBinaryDeploymentProvenance(t, fixture)
}

// runDeploymentMode runs the deployment's host helper in mode ("check-only"
// or "apply") and returns its report. A returned error is the helper's
// failure; a missing apply summary is a test failure.
func runDeploymentMode(t *testing.T, fixture esBinaryDeploymentFixture, fakeBin, mode string, extraEnv ...string) (map[string]any, error) {
	t.Helper()
	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	args := fmt.Sprintf("--summary-path %q", summaryPath)
	if mode == "apply" {
		args = "--apply " + args
	}
	backupRoot := filepath.Join(filepath.Dir(fixture.RepoRoot), "backup-root")
	env := []string{
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH=" + fixture.MutationLogPath,
		"REMOTE_ALPHA_TEST_BACKUP_ROOT=" + backupRoot,
	}
	env = append(env, extraEnv...)
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin, env...),
		esBinaryDeploymentExpectedSliceShell(fixture)+"remote_alpha_deploy_es_binaries_main "+args+"\n")
	report := output
	if mode == "apply" {
		summary, readErr := os.ReadFile(summaryPath)
		if readErr != nil {
			t.Fatalf("apply wrote no summary (%v): %v\n%s", readErr, err, output)
		}
		report = summary
	}
	return parseESBinaryDeploymentOutput(t, report), err
}

func deploymentConfigCheckBlocker(t *testing.T, payload map[string]any, service string) map[string]any {
	t.Helper()
	status := nestedMap(t, nestedMap(t, nestedMap(t, payload, "validation"), "config_checks"), service)
	if status["classification"] != "blocker" {
		t.Fatalf("the %s config check is %v, want a blocker", service, status)
	}
	return status
}

// TestRemoteAlphaESBinaryDeploymentRefusesAFolderItsGroupCanWriteBeforeAnyChange
// gives each config check, built from this tree, a config whose tls.key_file
// lies under a folder its group can write. The deployment refuses it with
// the service's words, in check-only and in apply, before it stops ES or
// changes any file.
func TestRemoteAlphaESBinaryDeploymentRefusesAFolderItsGroupCanWriteBeforeAnyChange(t *testing.T) {
	t.Parallel()
	checkers := map[string][]byte{}
	for _, name := range []string{"esconfigcheck", "agsconfigcheck", "egsconfigcheck"} {
		data, err := os.ReadFile(buildConfigCheck(t, name))
		if err != nil {
			t.Fatal(err)
		}
		checkers[name] = data
	}
	for _, service := range []string{"es", "ags", "egs"} {
		service := service
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{"check-only", "apply"} {
				mode := mode
				t.Run(mode, func(t *testing.T) {
					t.Parallel()
					tmpDir := t.TempDir()
					fakeBin := filepath.Join(tmpDir, "bin")
					if err := os.MkdirAll(fakeBin, 0o755); err != nil {
						t.Fatal(err)
					}
					fixture := setupESBinaryDeploymentFixture(t, tmpDir)
					setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
					configs := writeDeploymentConfigs(t, fixture)
					installDeploymentConfigCheckers(t, fixture, checkers)
					if err := os.Chmod(configs.keyFolders[service], 0o775); err != nil {
						t.Fatal(err)
					}
					payload, err := runDeploymentMode(t, fixture, fakeBin, mode)
					if err == nil {
						t.Fatalf("%s passed with a group-writable folder:\n%v", mode, payload)
					}
					status := deploymentConfigCheckBlocker(t, payload, service)
					want := "the new " + service + " would refuse " + configs.paths[service] + ", so nothing is installed: " +
						service + " config refused: " + configs.keyFolders[service] +
						", above tls.key_file, has mode 0775: its group and others must not write it"
					if got := fmt.Sprint(status["summary"]); got != want {
						t.Fatalf("the %s blocker says %q, want %q", service, got, want)
					}
					for _, name := range []string{"es", "ags", "egs"} {
						data, readErr := os.ReadFile(configs.paths[name])
						if readErr != nil {
							t.Fatal(readErr)
						}
						if !bytes.Equal(data, configs.configBytes[name]) {
							t.Fatalf("%s changed %s", mode, configs.paths[name])
						}
					}
					live, readErr := os.ReadFile(fixture.LiveESBinaryPath)
					if readErr != nil || string(live) != "old es live binary\n" {
						t.Fatalf("%s installed the es binary: %q (%v)", mode, live, readErr)
					}
					live, readErr = os.ReadFile(fixture.LiveRuntimePath)
					if readErr != nil || string(live) != "old runtime live binary\n" {
						t.Fatalf("%s installed the runtime binary: %q (%v)", mode, live, readErr)
					}
					if _, statErr := os.Stat(fixture.MutationLogPath); !os.IsNotExist(statErr) {
						t.Fatalf("%s restarted the service: %s", mode, readIfExists(fixture.MutationLogPath))
					}
					backupRoot := filepath.Join(tmpDir, "backup-root")
					if backups, _ := filepath.Glob(filepath.Join(backupRoot, "es-binary-deployment-*")); len(backups) != 0 {
						t.Fatalf("%s made a backup: %v", mode, backups)
					}
				})
			}
		})
	}
}

// TestRemoteAlphaESBinaryDeploymentUsesAnOlderCheckerThatKnowsOnlyConfigLoad
// runs the deployment with stand-ins for config checks of an older build,
// which call only config.Load, on configs whose tls.key_file lies under a
// folder its group can write. The deployment accepts the older answer in
// check-only and in apply, as it does for the build installed today and for
// one a rollback goes back to.
func TestRemoteAlphaESBinaryDeploymentUsesAnOlderCheckerThatKnowsOnlyConfigLoad(t *testing.T) {
	t.Parallel()
	checkers := map[string][]byte{}
	for _, name := range []string{"esconfigcheck", "agsconfigcheck", "egsconfigcheck"} {
		data, err := os.ReadFile(buildConfigCheckBeforePathRule(t, name))
		if err != nil {
			t.Fatal(err)
		}
		checkers[name] = data
	}
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture := setupESBinaryDeploymentFixture(t, tmpDir)
	setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
	configs := writeDeploymentConfigs(t, fixture)
	for _, service := range []string{"es", "ags", "egs"} {
		if err := os.Chmod(configs.keyFolders[service], 0o775); err != nil {
			t.Fatal(err)
		}
	}
	installDeploymentConfigCheckers(t, fixture, checkers)
	payload, err := runDeploymentMode(t, fixture, fakeBin, "check-only")
	if err != nil {
		t.Fatalf("check-only with the older checkers: %v\n%v", err, payload)
	}
	for _, service := range []string{"es", "ags", "egs"} {
		status := nestedMap(t, nestedMap(t, nestedMap(t, payload, "validation"), "config_checks"), service)
		want := "the new " + service + " accepts " + configs.paths[service]
		if status["classification"] != "pass" || status["summary"] != want {
			t.Fatalf("the %s config check: %v, want pass %q", service, status, want)
		}
	}
	summary, err := runDeploymentMode(t, fixture, fakeBin, "apply")
	if err != nil || summary["overall_classification"] != "pass" {
		t.Fatalf("apply with the older checkers: %v, %v", err, summary)
	}
	for _, name := range []string{"es", "es-runtime-support"} {
		got, readErr := os.ReadFile(filepath.Join(fixture.PayloadDir, name))
		if readErr != nil {
			t.Fatal(readErr)
		}
		dest := fixture.LiveESBinaryPath
		if name == "es-runtime-support" {
			dest = fixture.LiveRuntimePath
		}
		live, readErr := os.ReadFile(dest)
		if readErr != nil || !bytes.Equal(live, got) {
			t.Fatalf("apply with the older checkers installed %s = %q (%v)", name, live, readErr)
		}
	}
}

// TestRemoteAlphaESBinaryDeploymentRefusesAConfigCheckItCannotRunAsTheService
// makes the service account unusable (root, missing, or missing its group)
// and requires the deployment to refuse with that reason without running the
// check as root and without changing anything.
func TestRemoteAlphaESBinaryDeploymentRefusesAConfigCheckItCannotRunAsTheService(t *testing.T) {
	t.Parallel()
	type testCase struct {
		name, service, want string
		env                 []string
	}
	cases := []testCase{
		{"the account is root", "ags", "the config check agsconfigcheck could not run: the account ags is root",
			[]string{"ES_DEPLOY_TEST_UID_AGS=0"}},
		{"the account does not exist", "es", "the config check esconfigcheck could not run: the account es does not exist",
			[]string{"ES_DEPLOY_TEST_UID_ES=missing"}},
		{"the group does not exist", "egs", "the config check egsconfigcheck could not run: the group egs does not exist",
			[]string{"ES_DEPLOY_TEST_UID_EGS=12345", "ES_DEPLOY_TEST_GID_EGS=missing"}},
	}
	if os.Geteuid() != 0 {
		other := os.Geteuid() + 1
		cases = append(cases, testCase{"cannot change to the account", "ags",
			"the config check agsconfigcheck could not run:",
			[]string{fmt.Sprintf("ES_DEPLOY_TEST_UID_AGS=%d", other)}})
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{"check-only", "apply"} {
				mode := mode
				t.Run(mode, func(t *testing.T) {
					t.Parallel()
					tmpDir := t.TempDir()
					fakeBin := filepath.Join(tmpDir, "bin")
					if err := os.MkdirAll(fakeBin, 0o755); err != nil {
						t.Fatal(err)
					}
					fixture := setupESBinaryDeploymentFixture(t, tmpDir)
					setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
					payload, err := runDeploymentMode(t, fixture, fakeBin, mode, tc.env...)
					if err == nil {
						t.Fatalf("%s passed with an unusable account:\n%v", mode, payload)
					}
					status := deploymentConfigCheckBlocker(t, payload, tc.service)
					if got := fmt.Sprint(status["summary"]); !strings.HasPrefix(got, tc.want) {
						t.Fatalf("the %s blocker says %q, want it to start %q", tc.service, got, tc.want)
					}
					log := readIfExists(fixture.ConfigCheckLog)
					lines := strings.Split(strings.TrimSpace(log), "\n")
					if len(lines) != 2 {
						t.Fatalf("%s ran %d config checks, want the other two:\n%s", mode, len(lines), log)
					}
					for _, line := range lines {
						if strings.HasPrefix(line, tc.service+"configcheck ") {
							t.Fatalf("%s ran the %s config check as root or another account:\n%s", mode, tc.service, log)
						}
					}
					live, readErr := os.ReadFile(fixture.LiveESBinaryPath)
					if readErr != nil || string(live) != "old es live binary\n" {
						t.Fatalf("%s installed the es binary: %q (%v)", mode, live, readErr)
					}
					if _, statErr := os.Stat(fixture.MutationLogPath); !os.IsNotExist(statErr) {
						t.Fatalf("%s restarted the service: %s", mode, readIfExists(fixture.MutationLogPath))
					}
					backupRoot := filepath.Join(tmpDir, "backup-root")
					if backups, _ := filepath.Glob(filepath.Join(backupRoot, "es-binary-deployment-*")); len(backups) != 0 {
						t.Fatalf("%s made a backup: %v", mode, backups)
					}
				})
			}
		})
	}
}

// TestRemoteAlphaESBinaryDeploymentRunsConfigChecksAsTheServices runs the
// deployment as root with a supplementary group and requires each config
// check to run as its service's account (es, ags, egs), with that account's
// primary group and no other groups. It also runs it where the test's top
// folder is 0750 and belongs to another group, as the box's staging top may
// be: the checks still run, from folders of their own below
// /usr/local/lib/execution-substrate, and leave nothing behind.
func TestRemoteAlphaESBinaryDeploymentRunsConfigChecksAsTheServices(t *testing.T) {
	if !testutil.ContinueAsRoot(t) {
		return
	}
	const serviceUID, serviceGID, extraGroup = 65534, 4243, 4242
	for _, tc := range []struct {
		name     string
		mode     os.FileMode
		otherGID int
		restrict bool
	}{
		{name: "top folder 0755", mode: 0o755},
		{name: "top folder 0750 of another group", mode: 0o750, otherGID: extraGroup, restrict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir, err := os.MkdirTemp("/tmp", "es-binary-deployment-account-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(tmpDir); err != nil {
					t.Errorf("remove the test folder %s: %v", tmpDir, err)
				}
			})
			if err := os.Chmod(tmpDir, 0o755); err != nil {
				t.Fatal(err)
			}
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			fixture := setupESBinaryDeploymentFixture(t, tmpDir)
			setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
			for _, service := range []string{"es", "ags", "egs"} {
				checker := fmt.Sprintf(`#!/bin/sh
if [ "$(id -u)" != "%d" ] || [ "$(id -g)" != "%d" ] || [ "$(id -G)" != "%d" ]; then
  echo "ran as uid=$(id -u) gid=$(id -g) groups=$(id -G)" >&2
  exit 1
fi
echo "%s config accepted"
`, serviceUID, serviceGID, serviceGID, service)
				if err := os.WriteFile(filepath.Join(fixture.PayloadDir, service+"configcheck"), []byte(checker), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			rewriteESBinaryDeploymentProvenance(t, fixture)
			info, err := os.Stat(tmpDir)
			if err != nil {
				t.Fatal(err)
			}
			gid := info.Sys().(*syscall.Stat_t).Gid
			if int(gid) == serviceGID || int(gid) == extraGroup {
				t.Fatalf("the test's files already have group %d", gid)
			}
			if tc.restrict {
				if err := os.Lchown(tmpDir, -1, tc.otherGID); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(tmpDir, tc.mode); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Chmod(tmpDir, tc.mode); err != nil {
				t.Fatal(err)
			}
			credential := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: gid, Groups: []uint32{extraGroup}}}
			probe := exec.Command("id", "-G")
			probe.Dir = tmpDir
			probe.SysProcAttr = credential
			if out, err := probe.Output(); err != nil || !strings.Contains(" "+string(out), fmt.Sprintf(" %d", extraGroup)) {
				t.Fatalf("a process started like the deployment has groups %q (%v), want %d among them", out, err, extraGroup)
			}
			summaryPath := filepath.Join(tmpDir, "summary.json")
			script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\nremote_alpha_deploy_es_binaries_main --summary-path %q\n",
				repoPath("scripts/internal/remote_alpha_deploy_es_binaries.sh"),
				esBinaryDeploymentExpectedSliceShell(fixture), summaryPath)
			cmd := exec.Command("/bin/bash", "-c", script)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = envWithPath(fakeBin,
				fmt.Sprintf("ES_DEPLOY_TEST_UID_ES=%d", serviceUID), fmt.Sprintf("ES_DEPLOY_TEST_GID_ES=%d", serviceGID),
				fmt.Sprintf("ES_DEPLOY_TEST_UID_AGS=%d", serviceUID), fmt.Sprintf("ES_DEPLOY_TEST_GID_AGS=%d", serviceGID),
				fmt.Sprintf("ES_DEPLOY_TEST_UID_EGS=%d", serviceUID), fmt.Sprintf("ES_DEPLOY_TEST_GID_EGS=%d", serviceGID),
				"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"))
			cmd.SysProcAttr = credential
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("deployment check as root: %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
			}
			payload := parseESBinaryDeploymentOutput(t, stdout.Bytes())
			for _, service := range []string{"es", "ags", "egs"} {
				status := nestedMap(t, nestedMap(t, nestedMap(t, payload, "validation"), "config_checks"), service)
				if status["classification"] != "pass" {
					t.Fatalf("the %s config check did not run as %d:%d with group %d alone: %v",
						service, serviceUID, serviceGID, serviceGID, status)
				}
			}
			entries, err := os.ReadDir(fixture.CheckerParent)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("the config checks left %v in %s", entries, fixture.CheckerParent)
			}
		})
	}
}

// deploymentHelperPython returns the embedded Python source of the host-local
// deployment helper, without its final main() call.
func deploymentHelperPython(t *testing.T) string {
	t.Helper()
	source := testutil.Read(t, "scripts/internal/remote_alpha_deploy_es_binaries.sh")
	marker := "SCHEMA_VERSION = sys.argv[1]"
	at := strings.Index(source, marker)
	if at < 0 {
		t.Fatal("the deployment helper has no embedded Python source")
	}
	start := strings.LastIndex(source[:at], "<<'PY'\n")
	if start < 0 {
		t.Fatal("the embedded Python source has no start marker")
	}
	start += len("<<'PY'\n")
	end := strings.Index(source[start:], "\nmain()\n")
	if end < 0 {
		t.Fatal("the embedded Python source has no main call")
	}
	return source[start : start+end]
}

// TestRemoteAlphaESBinaryDeploymentAccountLookupAndCheckerRun holds the
// account lookup and the config check's process arguments: the production
// lookup (through pwd and grp) refuses a missing account, a missing group and
// a root account; a test account is passed to the check with its group and
// extra_groups empty; and an account that cannot be used is a blocker that
// never starts the check.
func TestRemoteAlphaESBinaryDeploymentAccountLookupAndCheckerRun(t *testing.T) {
	t.Parallel()
	block := filepath.Join(t.TempDir(), "deploy_helper.py")
	if err := os.WriteFile(block, []byte(deploymentHelperPython(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(t.TempDir(), "harness.py")
	const program = `import json
import os
import sys
import types

block_path = sys.argv[1]
os.environ["ES_DEPLOY_TEST_UID_ES"] = "9999"
sys.argv = ["-", "schema", "check_only", "/tmp/summary.json", "es",
            "/usr/local/lib/execution-substrate/bin/es", "/usr/local/bin/es-runtime-support",
            "/etc/execution-substrate/es.json", "/etc/execution-substrate/healthcheck.env",
            "/etc/systemd/system/es.service", "/tmp/backup", "/tmp/repo", "60", "/proc"]
source = open(block_path, encoding="utf-8").read()
ns = {"__name__": "__main__"}
exec(compile(source, block_path, "exec"), ns)
results = {"test_mode": ns["TEST_MODE"], "test_env_production": ns["test_env"]("UID_ES")}

class PwdEntry:
    pw_uid = 1234

class PwdZero:
    def getpwnam(self, name):
        return types.SimpleNamespace(pw_uid=0)

class Pwd:
    def getpwnam(self, name):
        if name == "missing":
            raise KeyError(name)
        return PwdEntry()

class GrpEntry:
    gr_gid = 4321

class Grp:
    def getgrnam(self, name):
        if name == "missing":
            raise KeyError(name)
        return GrpEntry()

def catch(function, *args):
    try:
        return {"ok": function(*args)}
    except Exception as exc:
        return {"error": str(exc), "type": type(exc).__name__}

ns["pwd"] = Pwd()
ns["grp"] = Grp()
results["user_ok"] = catch(ns["user_id"], "es")
results["user_missing"] = catch(ns["user_id"], "missing")
results["group_ok"] = catch(ns["group_id"], "es")
results["group_missing"] = catch(ns["group_id"], "missing")
results["account_ok"] = catch(ns["checker_account"], "es")
ns["pwd"] = PwdZero()
results["account_root"] = catch(ns["checker_account"], "es")
ns["pwd"] = Pwd()

ns["TEST_MODE"] = True
ns["test_env"] = lambda name: {"UID_ES": "1111", "GID_ES": "2222"}.get(name)
results["account_test"] = catch(ns["checker_account"], "es")
ns["test_env"] = lambda name: {"UID_ES": "1111"}.get(name)
results["account_test_no_gid"] = catch(ns["checker_account"], "es")
results["own_gid"] = os.getgid()
ns["test_env"] = lambda name: {"UID_ES": "0"}.get(name)
results["account_test_root"] = catch(ns["checker_account"], "es")

import tempfile
checker_parent = tempfile.mkdtemp(prefix="deploy-checkers-")
os.chmod(checker_parent, 0o755)
calls = []
class Completed:
    returncode = 0
    stdout = "accepted\n"
    stderr = ""

def fake_run(args, **kwargs):
    folder = os.path.dirname(args[0])
    info = os.stat(folder)
    calls.append({"args": args, "kwargs": kwargs,
                  "folder_mode": format(info.st_mode & 0o777, "04o"),
                  "checker": open(args[0], "rb").read().decode()})
    return Completed()

ns["subprocess"] = types.SimpleNamespace(run=fake_run, SubprocessError=Exception)
ns["test_env"] = lambda name: {"UID_ES": "1111", "GID_ES": "2222", "UID_AGS": "0",
                               "CHECKER_PARENT": checker_parent}.get(name)
payload = {"config_checks": {
    "esconfigcheck": b"#!/bin/sh\necho es\n",
    "agsconfigcheck": b"#!/bin/sh\necho ags\n",
    "egsconfigcheck": b"#!/bin/sh\necho egs\n"}}
results["run_checks"] = ns["run_config_checks"](payload)
results["calls"] = calls
results["checker_parent"] = checker_parent
results["left"] = os.listdir(checker_parent)
os.rmdir(checker_parent)
print(json.dumps(results, sort_keys=True))
`
	if err := os.WriteFile(harness, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-B", harness, block)
	cmd.Dir = t.TempDir()
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("run the account probe: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatal(err)
	}
	if got["test_mode"] != false {
		t.Fatalf("the pinned helper paths are test mode: %v", got["test_mode"])
	}
	if got["test_env_production"] != nil {
		t.Fatalf("a test hook was read outside test mode: %v", got["test_env_production"])
	}
	requireError := func(key, want string) {
		t.Helper()
		entry, ok := got[key].(map[string]any)
		if !ok || entry["error"] != want {
			t.Fatalf("%s = %v, want error %q", key, got[key], want)
		}
	}
	requireOK := func(key string, want any) {
		t.Helper()
		entry, ok := got[key].(map[string]any)
		if !ok || fmt.Sprint(entry["ok"]) != fmt.Sprint(want) {
			t.Fatalf("%s = %v, want ok %v", key, got[key], want)
		}
	}
	requireError("user_missing", "the account missing does not exist")
	requireError("group_missing", "the group missing does not exist")
	requireError("account_root", "the account es is root")
	requireError("account_test_root", "the account es is root")
	requireOK("user_ok", float64(1234))
	requireOK("group_ok", float64(4321))
	requireOK("account_ok", []any{float64(1234), float64(4321)})
	requireOK("account_test", []any{float64(1111), float64(2222)})
	requireOK("account_test_no_gid", []any{float64(1111), float64(os.Getgid())})
	checks := got["run_checks"].(map[string]any)
	esCheck := checks["es"].(map[string]any)
	if esCheck["classification"] != "pass" {
		t.Fatalf("the es config check: %v", esCheck)
	}
	agsCheck := checks["ags"].(map[string]any)
	if agsCheck["classification"] != "blocker" ||
		agsCheck["summary"] != "the config check agsconfigcheck could not run: the account ags is root" {
		t.Fatalf("the ags config check with a root account: %v", agsCheck)
	}
	calls := got["calls"].([]any)
	if len(calls) != 2 {
		t.Fatalf("ran %d config checks, want es and egs only: %v", len(calls), calls)
	}
	checkerParent := fmt.Sprint(got["checker_parent"])
	if left := fmt.Sprint(got["left"]); left != "[]" {
		t.Fatalf("config checks left %s behind in %s", left, checkerParent)
	}
	first := calls[0].(map[string]any)
	firstArgs := first["args"].([]any)
	folder := filepath.Dir(fmt.Sprint(firstArgs[0]))
	if filepath.Dir(folder) != checkerParent || !strings.HasPrefix(filepath.Base(folder), "execution-substrate-es-deployment-check.") ||
		filepath.Base(fmt.Sprint(firstArgs[0])) != "esconfigcheck" ||
		fmt.Sprint(firstArgs[1]) != "/etc/execution-substrate/es.json" {
		t.Fatalf("the es check arguments: %v (checker parent %s)", firstArgs, checkerParent)
	}
	if first["folder_mode"] != "0750" {
		t.Fatalf("the es check folder mode: %v", first["folder_mode"])
	}
	if first["checker"] != "#!/bin/sh\necho es\n" {
		t.Fatalf("the es check ran other bytes: %q", first["checker"])
	}
	kwargs := first["kwargs"].(map[string]any)
	if fmt.Sprint(kwargs["user"]) != "1111" || fmt.Sprint(kwargs["group"]) != "2222" ||
		fmt.Sprint(kwargs["extra_groups"]) != "[]" {
		t.Fatalf("the es check account: %v", kwargs)
	}
	if fmt.Sprint(kwargs["env"]) != "map[LC_ALL:C PATH:/usr/bin:/bin]" {
		t.Fatalf("the es check environment: %v", kwargs["env"])
	}
	second := calls[1].(map[string]any)
	secondKwargs := second["kwargs"].(map[string]any)
	if _, hasUser := secondKwargs["user"]; hasUser || secondKwargs["extra_groups"] != nil {
		t.Fatalf("the egs check ran with an account: %v", secondKwargs)
	}
}

// TestRemoteAlphaESBinaryDeploymentConfigCheckFolders runs without root and
// holds where each config check program is started from, that the folder and
// program are asked to be root:<service> 0750, that the program is the bytes
// of the payload, and that nothing is left behind.
func TestRemoteAlphaESBinaryDeploymentConfigCheckFolders(t *testing.T) {
	t.Parallel()
	block := filepath.Join(t.TempDir(), "deploy_helper.py")
	if err := os.WriteFile(block, []byte(deploymentHelperPython(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(t.TempDir(), "harness.py")
	const program = `import json
import os
import sys
import tempfile
import types

block_path, source_root = sys.argv[1], sys.argv[2]
checker_parent = os.path.join(source_root, "checkers")
os.mkdir(checker_parent, 0o755)
os.environ["ES_DEPLOY_TEST_UID_ES"] = "1111"
os.environ["ES_DEPLOY_TEST_GID_ES"] = "2222"
os.environ["ES_DEPLOY_TEST_UID_AGS"] = "1111"
os.environ["ES_DEPLOY_TEST_GID_AGS"] = "2222"
os.environ["ES_DEPLOY_TEST_UID_EGS"] = "1111"
os.environ["ES_DEPLOY_TEST_GID_EGS"] = "2222"
os.environ["ES_DEPLOY_TEST_CHECKER_PARENT"] = checker_parent
os.environ["ES_DEPLOY_TEST_ROOT_UID"] = "0"
sys.argv = ["-", "schema", "check_only", "/tmp/summary.json", "es",
            source_root + "/live/bin/es", source_root + "/live/bin/es-runtime-support",
            source_root + "/config/es.json", source_root + "/config/healthcheck.env",
            source_root + "/etc/systemd/system/es.service", "/tmp/backup", "/tmp/repo", "60", "/proc"]
source = open(block_path, encoding="utf-8").read()
ns = {"__name__": "__main__"}
exec(compile(source, block_path, "exec"), ns)
assert ns["TEST_MODE"] is True

# Stand in for root's ability to chown, recording what was asked for.
owners = []
def fake_fchown(fd, uid, gid):
    owners.append([uid, gid])
ns["os"].fchown = fake_fchown
ns["os"].geteuid = lambda: 0
modes = []
real_fchmod = os.fchmod
def fake_fchmod(fd, mode):
    modes.append(mode)
    real_fchmod(fd, mode)
ns["os"].fchmod = fake_fchmod

calls = []
class Completed:
    returncode = 0
    stdout = "accepted\n"
    stderr = ""
def fake_run(args, **kwargs):
    folder = os.path.dirname(args[0])
    info = os.stat(folder)
    calls.append({"args": args, "kwargs": kwargs, "folder_mode": format(info.st_mode & 0o777, "04o"),
                  "folder": folder, "checker": open(args[0], "rb").read().decode()})
    return Completed()
ns["subprocess"] = types.SimpleNamespace(run=fake_run, SubprocessError=Exception)
payload = {"config_checks": {
    "esconfigcheck": b"#!/bin/sh\necho es\n",
    "agsconfigcheck": b"#!/bin/sh\necho ags\n",
    "egsconfigcheck": b"#!/bin/sh\necho egs\n"}}
results = ns["run_config_checks"](payload)
print(json.dumps({"results": results, "calls": calls, "owners": owners,
                  "modes": modes, "left": os.listdir(checker_parent)}))
`
	if err := os.WriteFile(harness, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sourceRoot, "live", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-B", harness, block, sourceRoot)
	cmd.Dir = t.TempDir()
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("run the folder probe: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatal(err)
	}
	if left := fmt.Sprint(got["left"]); left != "[]" {
		t.Fatalf("the config checks left %s behind", left)
	}
	calls := got["calls"].([]any)
	if len(calls) != 3 {
		t.Fatalf("ran %d config checks, want three: %v", len(calls), calls)
	}
	wantBytes := map[string]string{"esconfigcheck": "#!/bin/sh\necho es\n", "agsconfigcheck": "#!/bin/sh\necho ags\n", "egsconfigcheck": "#!/bin/sh\necho egs\n"}
	for i, raw := range calls {
		call := raw.(map[string]any)
		args := call["args"].([]any)
		folder := fmt.Sprint(call["folder"])
		if filepath.Base(folder) == "" || !strings.HasPrefix(filepath.Base(folder), "execution-substrate-"+[]string{"es", "ags", "egs"}[i]+"-deployment-check.") ||
			filepath.Base(folder) == "execution-substrate-"+[]string{"es", "ags", "egs"}[i]+"-deployment-check." {
			t.Fatalf("the check folder is %q", folder)
		}
		if call["folder_mode"] != "0750" {
			t.Fatalf("the check folder %s has mode %v, want 0750", folder, call["folder_mode"])
		}
		checker := fmt.Sprint(args[0])
		if filepath.Base(checker) != []string{"esconfigcheck", "agsconfigcheck", "egsconfigcheck"}[i] ||
			call["checker"] != wantBytes[filepath.Base(checker)] {
			t.Fatalf("the check started %q holding %q", checker, call["checker"])
		}
		if args[1] != filepath.Join(sourceRoot, "config", []string{"es.json", "ags.json", "egs.json"}[i]) {
			t.Fatalf("the check config argument: %v", args)
		}
		kwargs := call["kwargs"].(map[string]any)
		if fmt.Sprint(kwargs["user"]) != "1111" || fmt.Sprint(kwargs["group"]) != "2222" ||
			fmt.Sprint(kwargs["extra_groups"]) != "[]" {
			t.Fatalf("the check account: %v", kwargs)
		}
	}
	owners := got["owners"].([]any)
	if len(owners) != 6 {
		t.Fatalf("asked for %d owners, want 6: %v", len(owners), owners)
	}
	for _, raw := range owners {
		entry := raw.([]any)
		if fmt.Sprint(entry[0]) != "0" || fmt.Sprint(entry[1]) != "2222" {
			t.Fatalf("the owner asked for is %v, want 0:2222", entry)
		}
	}
	modes := got["modes"].([]any)
	if len(modes) != 6 {
		t.Fatalf("asked for %d modes, want 6: %v", len(modes), modes)
	}
	for _, raw := range modes {
		if fmt.Sprint(raw) != fmt.Sprint(0o750) {
			t.Fatalf("the mode asked for is %v, want 0750", raw)
		}
	}
}

// TestRemoteAlphaESBinaryDeploymentRefusesAnUnreadableConfigCheck replaces a
// payload config check with a folder: reading it fails, and the deployment
// reports a structured blocker rather than failing with a traceback.
func TestRemoteAlphaESBinaryDeploymentRefusesAnUnreadableConfigCheck(t *testing.T) {
	t.Parallel()
	payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
		path := filepath.Join(f.PayloadDir, "agsconfigcheck")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	})
	found := false
	for _, raw := range payload["blockers"].([]any) {
		blocker := raw.(map[string]any)
		if blocker["scope"] == "local_payload" &&
			strings.Contains(fmt.Sprint(blocker["summary"]), "staged payload config check agsconfigcheck could not be read") {
			found = true
		}
	}
	if !found {
		t.Fatalf("an unreadable config check was not a structured blocker: %v", payload["blockers"])
	}
}

// TestRemoteAlphaESBinaryDeploymentConfigCheckTimeoutRemovesItsFolder makes
// the config check exceed its 60-second limit and requires the folder to be
// removed and the blocker to say what to do next.
func TestRemoteAlphaESBinaryDeploymentConfigCheckTimeoutRemovesItsFolder(t *testing.T) {
	t.Parallel()
	block := filepath.Join(t.TempDir(), "deploy_helper.py")
	if err := os.WriteFile(block, []byte(deploymentHelperPython(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(t.TempDir(), "harness.py")
	const program = `import json
import os
import subprocess as real_subprocess
import sys
import types

block_path, source_root = sys.argv[1], sys.argv[2]
checker_parent = os.path.join(source_root, "checkers")
os.mkdir(checker_parent, 0o755)
os.environ["ES_DEPLOY_TEST_UID_ES"] = "1111"
os.environ["ES_DEPLOY_TEST_GID_ES"] = "2222"
os.environ["ES_DEPLOY_TEST_UID_AGS"] = "0"
os.environ["ES_DEPLOY_TEST_UID_EGS"] = "0"
os.environ["ES_DEPLOY_TEST_CHECKER_PARENT"] = checker_parent
sys.argv = ["-", "schema", "check_only", "/tmp/summary.json", "es",
            source_root + "/live/bin/es", source_root + "/live/bin/es-runtime-support",
            source_root + "/config/es.json", source_root + "/config/healthcheck.env",
            source_root + "/etc/systemd/system/es.service", "/tmp/backup", "/tmp/repo", "60", "/proc"]
source = open(block_path, encoding="utf-8").read()
ns = {"__name__": "__main__"}
exec(compile(source, block_path, "exec"), ns)
def fake_run(args, **kwargs):
    raise real_subprocess.TimeoutExpired(args[0], kwargs.get("timeout", 60))
ns["subprocess"] = types.SimpleNamespace(run=fake_run, TimeoutExpired=real_subprocess.TimeoutExpired,
                                         SubprocessError=real_subprocess.SubprocessError)
payload = {"config_checks": {"esconfigcheck": b"#!/bin/sh\nexit 0\n",
                             "agsconfigcheck": b"#!/bin/sh\nexit 0\n",
                             "egsconfigcheck": b"#!/bin/sh\nexit 0\n"}}
results = ns["run_config_checks"](payload)
print(json.dumps({"es": results["es"], "left": os.listdir(checker_parent)}))
`
	if err := os.WriteFile(harness, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sourceRoot, "live", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-B", harness, block, sourceRoot)
	cmd.Dir = t.TempDir()
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("run the timeout probe: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatal(err)
	}
	if left := fmt.Sprint(got["left"]); left != "[]" {
		t.Fatalf("a timed-out config check left %s behind", left)
	}
	es := got["es"].(map[string]any)
	summary := fmt.Sprint(es["summary"])
	if es["classification"] != "blocker" || !strings.Contains(summary, "did not finish within 60 s") ||
		!strings.Contains(summary, "then run again") {
		t.Fatalf("a timed-out config check: %v", es)
	}
}

// TestRemoteAlphaESBinaryDeploymentRefusesAConfigCheckThatDoesNotMatchItsRecord
// alters a payload config check without its build-provenance.json SHA-256 and
// requires the deployment to refuse it before starting anything.
func TestRemoteAlphaESBinaryDeploymentRefusesAConfigCheckThatDoesNotMatchItsRecord(t *testing.T) {
	t.Parallel()
	payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
		if err := os.WriteFile(filepath.Join(f.PayloadDir, "agsconfigcheck"), []byte("#!/bin/sh\necho tampered\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	})
	blockers := payload["blockers"].([]any)
	found := false
	for _, raw := range blockers {
		blocker := raw.(map[string]any)
		if blocker["scope"] == "local_payload" &&
			strings.Contains(fmt.Sprint(blocker["summary"]), "the payload file agsconfigcheck does not match its build-provenance.json SHA-256") {
			found = true
		}
	}
	if !found {
		t.Fatalf("a config check that does not match its record was not refused: %v", blockers)
	}
}

// TestRemoteAlphaESBinaryDeploymentRefusesAConfigCheckWithoutAProvenanceHash
// removes the SHA-256 record and requires the deployment to refuse before
// starting any config check.
func TestRemoteAlphaESBinaryDeploymentRefusesAConfigCheckWithoutAProvenanceHash(t *testing.T) {
	t.Parallel()
	payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
		path := filepath.Join(f.PayloadDir, "build-provenance.json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var prov map[string]any
		if err := json.Unmarshal(data, &prov); err != nil {
			t.Fatal(err)
		}
		delete(prov, "sha256")
		out, err := json.MarshalIndent(prov, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	found := false
	for _, raw := range payload["blockers"].([]any) {
		blocker := raw.(map[string]any)
		if blocker["scope"] == "local_payload" &&
			strings.Contains(fmt.Sprint(blocker["summary"]), "staged build provenance has no SHA-256 record for the payload's config checks") {
			found = true
		}
	}
	if !found {
		t.Fatalf("a payload without a provenance SHA-256 record was not refused: %v", payload["blockers"])
	}
}

// TestRemoteAlphaESBinaryDeploymentNamesALeftConfigCheckFolder plants a folder
// a stopped run could have left, and requires it to be named as the service
// upgrade names its left folders, before anything runs.
func TestRemoteAlphaESBinaryDeploymentNamesALeftConfigCheckFolder(t *testing.T) {
	t.Parallel()
	var planted string
	payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
		planted = filepath.Join(f.CheckerParent, "execution-substrate-es-deployment-check.abcd1234")
		if err := os.Mkdir(planted, 0o750); err != nil {
			t.Fatal(err)
		}
	})
	blockers := payload["blockers"].([]any)
	want := planted + " was left by a config check of this deployment and may hold a copy of esconfigcheck: remove it with `rm -r " + planted + "`"
	found := false
	for _, raw := range blockers {
		blocker := raw.(map[string]any)
		if blocker["scope"] == "config_check_folders" && blocker["summary"] == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("no blocker names the left folder %q: %v", want, blockers)
	}
}

// TestRemoteAlphaESBinaryDeploymentRemovesTheConfigCheckFolderOnAFailedCheckAndSignal
// makes a config check fail, and another wait until it is stopped by a signal,
// and requires both to leave no folder behind.
func TestRemoteAlphaESBinaryDeploymentRemovesTheConfigCheckFolderOnAFailedCheckAndSignal(t *testing.T) {
	t.Parallel()
	t.Run("a failed check", func(t *testing.T) {
		t.Parallel()
		var checkerParent string
		payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
			checkerParent = f.CheckerParent
			if err := os.WriteFile(filepath.Join(f.PayloadDir, "esconfigcheck"), []byte("#!/bin/sh\necho refused >&2\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			rewriteESBinaryDeploymentProvenance(t, f)
		})
		es := nestedMap(t, nestedMap(t, nestedMap(t, payload, "validation"), "config_checks"), "es")
		if es["classification"] != "blocker" {
			t.Fatalf("a failed check did not block: %v", es)
		}
		entries, err := os.ReadDir(checkerParent)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("a failed config check left %v in %s", entries, checkerParent)
		}
	})
	t.Run("a signal", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		fakeBin := filepath.Join(tmpDir, "bin")
		if err := os.MkdirAll(fakeBin, 0o755); err != nil {
			t.Fatal(err)
		}
		fixture := setupESBinaryDeploymentFixture(t, tmpDir)
		setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
		marker := filepath.Join(tmpDir, "checker-started")
		checker := fmt.Sprintf("#!/bin/sh\n: > %q\nend=$(( $(date +%%s) + 110 ))\n"+
			"while [ \"$(date +%%s)\" -lt \"$end\" ]\ndo sleep 1\ndone\n", marker)
		if err := os.WriteFile(filepath.Join(fixture.PayloadDir, "esconfigcheck"), []byte(checker), 0o755); err != nil {
			t.Fatal(err)
		}
		rewriteESBinaryDeploymentProvenance(t, fixture)
		summaryPath := filepath.Join(tmpDir, "summary.json")
		script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\nremote_alpha_deploy_es_binaries_main --summary-path %q\n",
			repoPath("scripts/internal/remote_alpha_deploy_es_binaries.sh"),
			esBinaryDeploymentExpectedSliceShell(fixture), summaryPath)
		cmd := exec.Command("/bin/bash", "-c", script)
		cmd.Dir = executionSubstrateRepoRoot
		cmd.Env = envWithPath(fakeBin,
			"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+fixture.MutationLogPath,
			"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			if _, err := os.Lstat(marker); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("the config check never started:\n%s", out.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		err := cmd.Wait()
		if err == nil {
			t.Fatalf("the deployment passed after a signal:\n%s", out.String())
		}
		entries, readErr := os.ReadDir(fixture.CheckerParent)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("a config check stopped by a signal left %v in %s:\n%s", entries, fixture.CheckerParent, out.String())
		}
	})
}

func runConfigCheckProgramWithEnv(t *testing.T, helper, configPath string, extra ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(helper, configPath)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), extra...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run %s: %v", helper, err)
	}
	return stdout.String(), stderr.String(), exitErr.ExitCode()
}

// TestARSConfigCheckAcceptsAMissingRuntimeDirOnlyForTheUpgradeCandidate holds
// the ARS check to the upgrade's candidate rule: a missing
// storage.runtime_dir is accepted only when the upgrade says its drop-in
// makes the folder, and only when the folder above it passes the rule; the
// ordinary check, and the live config's, still refuse it. An unknown
// variable value is not the candidate rule.
func TestARSConfigCheckAcceptsAMissingRuntimeDirOnlyForTheUpgradeCandidate(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "")
	helper := buildConfigCheck(t, "arsconfigcheck")
	path, _ := writeLocalConfig(t, "ars")
	var runtimeDir string
	for _, trusted := range trustedPathsOf(t, "ars", path) {
		if trusted.Name == arsconfig.RuntimeDirPath {
			runtimeDir = trusted.Value
		}
	}
	if runtimeDir == "" {
		t.Fatal("the ARS config trusts no runtime directory")
	}
	if err := os.RemoveAll(runtimeDir); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runConfigCheckProgram(t, helper, path); code != 1 || !strings.Contains(stderr, "no such file or directory") {
		t.Fatalf("the ordinary ARS check with a missing runtime directory: exit %d %q", code, stderr)
	}
	if stdout, stderr, code := runConfigCheckProgramWithEnv(t, helper, path, "ARS_CONFIG_CHECK_RUNTIME_DIR_MADE=1"); code != 0 ||
		stdout != "ars config accepted\n" || stderr != "" {
		t.Fatalf("the candidate ARS check with a missing runtime directory: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if _, stderr, code := runConfigCheckProgramWithEnv(t, helper, path, "ARS_CONFIG_CHECK_RUNTIME_DIR_MADE=0"); code != 1 ||
		!strings.Contains(stderr, "no such file or directory") {
		t.Fatalf("the ARS check with another variable value: exit %d %q", code, stderr)
	}
	parent := filepath.Dir(runtimeDir)
	if err := os.Chmod(parent, 0o775); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatal(err)
		}
	}()
	if _, stderr, code := runConfigCheckProgramWithEnv(t, helper, path, "ARS_CONFIG_CHECK_RUNTIME_DIR_MADE=1"); code != 1 ||
		!strings.Contains(stderr, parent) || !strings.Contains(stderr, "has mode 0775") {
		t.Fatalf("the candidate ARS check below a group-writable folder: exit %d %q", code, stderr)
	}
}

// TestESConfigCheckAcceptsAMissingMadeByApplyPathOnlyWhenNamed holds the ES
// check to its first check's rule: only a trusted path named in
// ES_CONFIG_CHECK_MADE_AT_START may be missing, with its folders above held
// to the rule; the ordinary check still refuses it and an unknown name is
// refused.
func TestESConfigCheckAcceptsAMissingMadeByApplyPathOnlyWhenNamed(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "")
	helper := buildConfigCheck(t, "esconfigcheck")
	path, _ := writeLocalConfig(t, "es")
	var ca string
	for _, trusted := range trustedPathsOf(t, "es", path) {
		if trusted.Name == "nomad.root_ca_file" {
			ca = trusted.Value
		}
	}
	if ca == "" {
		t.Fatal("the ES config trusts no nomad.root_ca_file")
	}
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runConfigCheckProgram(t, helper, path); code != 1 || !strings.Contains(stderr, "no such file or directory") {
		t.Fatalf("the ordinary ES check with the Nomad CA file missing: exit %d %q", code, stderr)
	}
	if stdout, stderr, code := runConfigCheckProgramWithEnv(t, helper, path, "ES_CONFIG_CHECK_MADE_AT_START=nomad.root_ca_file"); code != 0 ||
		stdout != "es config accepted\n" || stderr != "" {
		t.Fatalf("the first ES check with the Nomad CA file missing: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if _, stderr, code := runConfigCheckProgramWithEnv(t, helper, path, "ES_CONFIG_CHECK_MADE_AT_START=no.such_path"); code != 1 ||
		!strings.Contains(stderr, "is not a trusted path") {
		t.Fatalf("the ES check with an unknown made-at-start path: exit %d %q", code, stderr)
	}
	parent := filepath.Dir(ca)
	if err := os.Chmod(parent, 0o775); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatal(err)
		}
	}()
	if _, stderr, code := runConfigCheckProgramWithEnv(t, helper, path, "ES_CONFIG_CHECK_MADE_AT_START=nomad.root_ca_file"); code != 1 ||
		!strings.Contains(stderr, parent) || !strings.Contains(stderr, "has mode 0775") {
		t.Fatalf("the first ES check below a group-writable folder: exit %d %q", code, stderr)
	}
}
