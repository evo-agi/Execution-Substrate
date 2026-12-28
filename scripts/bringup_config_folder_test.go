package scripts_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A folder passes `test -r`. Bring-up refuses one that a setting names in
// place of a file before it asks Docker or Nomad anything. Otherwise a folder
// in NOMAD_CONFIG shows only when Nomad starts, after three services.
func TestBringupRefusesAFolderInPlaceOfAFileBeforeItStartsAnything(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	folder := filepath.Join(root, "folder")
	for _, path := range []string{bin, folder} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"docker", "nomad", "curl"} {
		body := "#!/bin/sh\necho \"" + name + " $*\" >> \"$STUB_CALLS\"\nexit 1\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(root, "readable")
	writeBringupTestFile(t, file, []byte("x"))
	esConfig, fields := goodBringupSubmitConfig(t, root)
	settings := map[string]string{
		"ARS_CONFIG": file, "EGS_CONFIG": file, "AGS_CONFIG": file, "ES_CONFIG": esConfig,
		"ARS_URL": "https://127.0.0.1:1", "EGS_URL": "https://127.0.0.1:1",
		"AGS_URL": "https://127.0.0.1:1", "ES_URL": "https://127.0.0.1:1",
		"CA_CERT": file, "NOMAD_CONFIG": file, "NOMAD_CACERT": file, "NOMAD_ADDR": fields["base_url"],
		"NOMAD_TOKEN_FILE": fields["token_file"],
		"ARS_READ_CERT":    file, "ARS_READ_KEY": file, "CALLER_CERT": file, "CALLER_KEY": file,
	}
	run := func(t *testing.T, action, setting string) (result bringupRunResult, calls, state string) {
		dir := t.TempDir()
		calls, state = filepath.Join(dir, "calls"), filepath.Join(dir, "bringup")
		env := []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
			"STUB_CALLS=" + calls, "BRINGUP_DIR=" + state, "BRINGUP_PROFILE=full", "READY_TIMEOUT_SECONDS=1",
		}
		for name, value := range settings {
			if name == setting {
				value = folder
			}
			env = append(env, name+"="+value)
		}
		return runBringupScript(t, "exec bash scripts/01_bringup.sh "+action, nil, env...), calls, state
	}

	for action, rows := range map[string]map[string]string{
		"up": {
			"ARS_CONFIG": "", "EGS_CONFIG": "", "AGS_CONFIG": "", "ES_CONFIG": "",
			"CA_CERT": "", "NOMAD_CONFIG": "", "NOMAD_CACERT": "",
			"ARS_READ_CERT": "ARS read client cert", "ARS_READ_KEY": "ARS read client key",
			"CALLER_CERT": "health-check client cert", "CALLER_KEY": "health-check client key",
		},
		"check": {
			"ES_CONFIG": "", "CA_CERT": "", "NOMAD_CACERT": "",
			"ARS_READ_CERT": "ARS read client cert", "ARS_READ_KEY": "ARS read client key",
			"CALLER_CERT": "health-check client cert", "CALLER_KEY": "health-check client key",
		},
	} {
		// The stand-ins are asked when nothing is refused, so an empty list
		// of calls below means something.
		t.Run(action+" with files", func(t *testing.T) {
			result, calls, _ := run(t, action, "")
			if got, err := os.ReadFile(calls); err != nil || len(got) == 0 {
				t.Fatalf("no stand-in was asked: %v\n%s", err, result.stderr)
			}
		})
		for setting, label := range rows {
			t.Run(action+" with a folder for "+setting, func(t *testing.T) {
				if label == "" {
					label = setting
				}
				result, calls, state := run(t, action, setting)
				requireBringupExitCode(t, action, result.err, 1)
				if want := label + " must point to a readable file: " + folder + "\n"; result.stderr != want {
					t.Errorf("stderr %q, want %q", result.stderr, want)
				}
				if strings.TrimSpace(result.stdout) != "" {
					t.Errorf("stdout %q", result.stdout)
				}
				for _, path := range []string{calls, state} {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Errorf("%s is there after the refusal: %v", filepath.Base(path), err)
					}
				}
			})
		}
	}
}
