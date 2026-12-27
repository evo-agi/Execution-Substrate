package app_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The launcher makes and mounts execution.staging_root_dir and
// execution.results_root_dir and mounts
// execution.spire_workload_api_socket_path. It refuses, before it removes or
// starts any container, a name that would not reach ES as the same path: one
// with white space around it, which ES trims in some places and not in
// others, and one that a mount's line cannot carry.
func TestESLauncherRefusesExecutionPathsItCannotMountForES(t *testing.T) {
	for _, test := range []struct{ name, field, path string }{
		{"a staging root that ends in a space", "staging_root_dir", "{proof}/es-staging "},
		{"a staging root that starts with a space", "staging_root_dir", " {proof}/es-staging"},
		{"a results root that ends in a no-break space", "results_root_dir", "{proof}/es-results\u00a0"},
		{"a SPIRE socket that ends in a space", "spire_workload_api_socket_path", "{proof}/agent.sock "},
		{"a staging root with a colon", "staging_root_dir", "{proof}/es:staging"},
		{"a staging root with an escaped lone surrogate", "staging_root_dir", "{proof}/es-" + rawJSONLoneSurrogate},
		{"a results root with a line break", "results_root_dir", "{proof}/es\nresults"},
		{"a results root with a C1 control character", "results_root_dir", "{proof}/es-\u0085results"},
		{"a results root with U+FFFD", "results_root_dir", "{proof}/es-\ufffd"},
		{"a SPIRE socket with a tab", "spire_workload_api_socket_path", "{proof}/agent\tsock"},
		{"a SPIRE socket with an escaped lone high surrogate", "spire_workload_api_socket_path", "{proof}/agent-" + rawJSONLoneHighSurrogate},
	} {
		t.Run(test.name, func(t *testing.T) {
			l, output, events, err := runESLauncherWithExecutionPaths(t, nil, "", map[string]string{test.field: test.path})
			want := "ES staging invariant failed: execution." + test.field + " starts or ends with white space, or holds a colon, a control character, U+FFFD or a lone surrogate: name it by a path without these\n"
			if err == nil || output != want || events != "docker image\n" {
				t.Fatalf("the launcher: err=%v events=%q output=%q, want only the refusal %q", err, events, output, want)
			}
			entries, err := os.ReadDir(filepath.Join(l.workspace, "proof"))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if entry.IsDir() {
					t.Errorf("the refusing launcher left the folder %q", entry.Name())
				}
			}
		})
	}
}

// A root that es.json leaves empty or blank has no folder to mount.
func TestESLauncherRefusesABlankExecutionRoot(t *testing.T) {
	for _, field := range []string{"staging_root_dir", "results_root_dir"} {
		for _, path := range []string{"", " "} {
			t.Run(fmt.Sprintf("%s %q", field, path), func(t *testing.T) {
				_, output, events, err := runESLauncherWithExecutionPaths(t, nil, "", map[string]string{field: path})
				if want := "ES staging invariant failed: execution roots config is invalid\n"; err == nil || output != want || events != "docker image\n" {
					t.Fatalf("the launcher: err=%v events=%q output=%q, want only the refusal %q", err, events, output, want)
				}
			})
		}
	}
}

// A SPIRE socket, and paths with a space or a letter outside ASCII inside
// them, are mounted by the name es.json gives.
func TestESLauncherMountsExecutionPathsByName(t *testing.T) {
	l, output, events, err := runESLauncherWithExecutionPaths(t, nil, "", map[string]string{
		"staging_root_dir":               "{proof}/es staging",
		"results_root_dir":               "{proof}/r\u00e9sultats",
		"spire_workload_api_socket_path": "{proof}/spire agent.sock",
	})
	if err != nil || events != "docker image\ndocker rm\ndocker container\ndocker container\ndocker run\n" {
		t.Fatalf("the launcher did not start ES: err=%v events=%q output=%q", err, events, output)
	}
	proof := filepath.Join(l.workspace, "proof")
	for _, mount := range []string{"/es staging:rw", "/r\u00e9sultats:rw", "/spire agent.sock:ro"} {
		path, mode, _ := strings.Cut(mount, ":")
		assertESLauncherMounted(t, l, proof+path+":"+proof+path+":"+mode)
	}
}

// Under a Latin-1 locale the launcher makes and mounts the staging root that
// ES opens, named in UTF-8, and no folder named in the locale's encoding.
func TestESLauncherReadsExecutionRootsInUTF8UnderALatin1Locale(t *testing.T) {
	locale := latin1LocaleEnv(t)
	l, output, events, err := runESLauncherWithExecutionPaths(t, nil, "", map[string]string{"staging_root_dir": "{proof}/staging-\u00e9"}, locale...)
	if err != nil || events != "docker image\ndocker rm\ndocker container\ndocker container\ndocker run\n" {
		t.Fatalf("the launcher did not start ES under %q: err=%v events=%q output=%q", locale, err, events, output)
	}
	proof := filepath.Join(l.workspace, "proof")
	staging := proof + "/staging-\u00e9"
	assertESLauncherMounted(t, l, staging+":"+staging+":rw")
	entries, err := os.ReadDir(proof)
	if err != nil {
		t.Fatal(err)
	}
	var folders []string
	for _, entry := range entries {
		if entry.IsDir() {
			folders = append(folders, entry.Name())
		}
	}
	if got, want := strings.Join(folders, " "), "es-results staging-\u00e9"; got != want {
		t.Fatalf("the launcher left the folders %q, want %q", got, want)
	}
}
