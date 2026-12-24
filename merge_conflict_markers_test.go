package executionsubstrate_test

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The markers are built from parts so this file passes its own guard.
var (
	mergeConflictStartMarker = strings.Repeat("<", 7) + " "
	mergeConflictEndMarker   = strings.Repeat(">", 7) + " "
)

// mergeConflictMarkerLines returns the 1-based line numbers of every line in
// content that starts with seven '<' or '>' characters followed by a space.
// A line of '=' characters is allowed because Markdown uses it for headings.
func mergeConflictMarkerLines(content []byte) []int {
	var lines []int
	for index, line := range strings.Split(string(content), "\n") {
		if strings.HasPrefix(line, mergeConflictStartMarker) || strings.HasPrefix(line, mergeConflictEndMarker) {
			lines = append(lines, index+1)
		}
	}
	return lines
}

// mergeConflictFindings returns sorted "file:line" entries for every leftover
// merge conflict marker in files.
func mergeConflictFindings(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var findings []string
	for _, name := range names {
		for _, line := range mergeConflictMarkerLines(files[name]) {
			findings = append(findings, fmt.Sprintf("%s:%d", name, line))
		}
	}
	return findings
}

// TestRepositoryTextFilesHoldNoMergeConflictMarkers fails when any repository
// text file holds a line that starts with a leftover merge conflict marker.
func TestRepositoryTextFilesHoldNoMergeConflictMarkers(t *testing.T) {
	t.Parallel()
	files := repositoryTextFiles(t)
	if findings := mergeConflictFindings(files); len(findings) > 0 {
		t.Fatalf("leftover merge conflict markers found; resolve them:\n%s", strings.Join(findings, "\n"))
	}
}

func TestMergeConflictMarkerLines(t *testing.T) {
	t.Parallel()
	start := strings.Repeat("<", 7) + " "
	end := strings.Repeat(">", 7) + " "
	sixLeft := strings.Repeat("<", 6) + " "
	sixRight := strings.Repeat(">", 6) + " "
	eightLeft := strings.Repeat("<", 8) + " "
	eightRight := strings.Repeat(">", 8) + " "
	sevenLeft := strings.Repeat("<", 7)
	sevenRight := strings.Repeat(">", 7)
	divider := strings.Repeat("=", 7)

	cases := []struct {
		name    string
		content string
		want    []int
	}{
		{
			name:    "start marker on first line with trailing newline",
			content: start + "HEAD\nline 2\nline 3\n",
			want:    []int{1},
		},
		{
			name:    "start marker on first line without trailing newline",
			content: start + "HEAD\nline 2\nline 3",
			want:    []int{1},
		},
		{
			name:    "end marker on first line with trailing newline",
			content: end + "branch\nline 2\n",
			want:    []int{1},
		},
		{
			name:    "end marker on first line without trailing newline",
			content: end + "branch",
			want:    []int{1},
		},
		{
			name:    "start marker on middle line with trailing newline",
			content: "line 1\n" + start + "HEAD\nline 3\n",
			want:    []int{2},
		},
		{
			name:    "end marker on middle line without trailing newline",
			content: "line 1\n" + end + "branch\nline 3",
			want:    []int{2},
		},
		{
			name:    "start marker on last line with trailing newline",
			content: "line 1\nline 2\n" + start + "HEAD\n",
			want:    []int{3},
		},
		{
			name:    "start marker on last line without trailing newline",
			content: "line 1\nline 2\n" + start + "HEAD",
			want:    []int{3},
		},
		{
			name:    "end marker on last line with trailing newline",
			content: "line 1\nline 2\n" + end + "branch\n",
			want:    []int{3},
		},
		{
			name:    "end marker on last line without trailing newline",
			content: "line 1\nline 2\n" + end + "branch",
			want:    []int{3},
		},
		{
			name:    "both markers around divider",
			content: "before\n" + start + "HEAD\nours\n" + divider + "\ntheirs\n" + end + "branch\nafter\n",
			want:    []int{2, 6},
		},
		{
			name:    "markers with nothing after the space",
			content: start + "\n" + end,
			want:    []int{1, 2},
		},
		{
			name:    "equals divider line alone",
			content: "Heading\n" + divider + "\nbody\n",
			want:    nil,
		},
		{
			name:    "markers not at start of line",
			content: " " + start + "HEAD\n\t" + end + "branch\ntext " + start + "HEAD\ntext " + end + "branch\n",
			want:    nil,
		},
		{
			name:    "six marker characters",
			content: sixLeft + "HEAD\n" + sixRight + "branch\n",
			want:    nil,
		},
		{
			name:    "eight marker characters",
			content: eightLeft + "HEAD\n" + eightRight + "branch\n",
			want:    nil,
		},
		{
			name:    "seven marker characters without a space",
			content: sevenLeft + "\n" + sevenRight + "\n" + sevenLeft + "HEAD\n" + sevenRight + "branch\n",
			want:    nil,
		},
		{
			name:    "empty file",
			content: "",
			want:    nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mergeConflictMarkerLines([]byte(tc.content))
			if !slices.Equal(got, tc.want) {
				t.Errorf("mergeConflictMarkerLines(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}

	got := mergeConflictFindings(map[string][]byte{
		"b.txt": []byte("ok\n" + end + "branch\n"),
		"a.md":  []byte("Heading\n" + divider + "\n" + start + "HEAD\n"),
		"c.go":  []byte("package c\n"),
	})
	want := []string{"a.md:3", "b.txt:2"}
	if !slices.Equal(got, want) {
		t.Errorf("mergeConflictFindings() = %q, want %q", got, want)
	}
	if clean := mergeConflictFindings(map[string][]byte{"clean.md": []byte("Title\n" + divider + "\n")}); len(clean) != 0 {
		t.Errorf("mergeConflictFindings(clean) = %q, want none", clean)
	}
}
