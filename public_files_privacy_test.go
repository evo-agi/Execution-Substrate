package executionsubstrate_test

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The repository is public, so its files carry no private details of the
// people and machines that run ES (AGENTS.md section 8): no address in
// 192.168.0.0/16, where home networks live, and no home folder of a named
// account. Examples use the example LAN 10.0.0.0/24 or a documentation
// range, and $HOME or a placeholder account.

// homeNetworkAddress matches an IPv4 address or network in 192.168.0.0/16,
// also written with escaped dots as in a regular expression.
var homeNetworkAddress = regexp.MustCompile(`\b192\\?\.168\\?\.\d{1,3}\\?\.\d{1,3}(?:/\d{1,3})?\b`)

// homeNetworkRange is the one allowed match: the range itself, as named in
// the lists of private ranges.
const homeNetworkRange = "192.168.0.0/16"

// homeFolder matches a macOS or Linux home folder path and captures the
// account name. A path segment that only ends in "home" ("/srv/home/x") is
// not a home folder.
var homeFolder = regexp.MustCompile(`(?:^|[^A-Za-z0-9._~-])(/(?:Users|home)/([A-Za-z0-9._-]+))`)

// placeholderAccountNames are the account names examples and fixtures may
// use; AGENTS.md section 8 lists them in this order.
var placeholderAccountNames = []string{"alice", "intruder", "go"}

var placeholderAccounts = func() map[string]bool {
	accounts := map[string]bool{}
	for _, name := range placeholderAccountNames {
		accounts[name] = true
	}
	return accounts
}()

// privateDetails returns one "path:line: finding" line for each address in
// 192.168.0.0/16 other than the range itself, and each home folder of an
// account that is not a placeholder, in the files. Files with a NUL byte
// are binary and skipped.
func privateDetails(files []string, read func(string) ([]byte, error)) ([]string, error) {
	var findings []string
	for _, file := range files {
		content, err := read(file)
		if err != nil {
			return nil, err
		}
		if bytes.IndexByte(content, 0) >= 0 {
			continue
		}
		for number, line := range strings.Split(string(content), "\n") {
			for _, address := range homeNetworkAddress.FindAllString(line, -1) {
				if strings.ReplaceAll(address, `\`, "") != homeNetworkRange {
					findings = append(findings, fmt.Sprintf("%s:%d: %s is a home-network address; use the example LAN 10.0.0.0/24 or a documentation range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)", file, number+1, address))
				}
			}
			for _, match := range homeFolder.FindAllStringSubmatch(line, -1) {
				if !placeholderAccounts[match[2]] {
					findings = append(findings, fmt.Sprintf("%s:%d: %s is the home folder of a named account; use $HOME or a placeholder account (alice)", file, number+1, match[1]))
				}
			}
		}
	}
	return findings, nil
}

func checkPrivateDetails(files []string, read func(string) ([]byte, error)) error {
	findings, err := privateDetails(files, read)
	if err != nil {
		return err
	}
	if len(findings) > 0 {
		return fmt.Errorf("public files name private details (AGENTS.md section 8):\n%s", strings.Join(findings, "\n"))
	}
	return nil
}

func TestPublicFilesNameNoHomeNetworkAddressOrHomeFolder(t *testing.T) {
	t.Parallel()
	files, _ := repositoryFiles(t)
	if err := checkPrivateDetails(files, os.ReadFile); err != nil {
		t.Fatal(err)
	}
}

// The inputs are built from pieces so that this file passes its own guard.
func TestPrivateDetailsFindsEveryShape(t *testing.T) {
	t.Parallel()
	lan := "192." + "168."
	users, home := "/"+"Users/", "/"+"home/"
	sources := map[string]string{
		"address.md":       "the box is at " + lan + "7.5 on Wi-Fi\n",
		"network.go":       "\tSSHSources: \"" + lan + "7.0/24 fe80::/10\",\n",
		"port.txt":         "listen " + lan + "7.5:8445\n",
		"mapped.txt":       "peer [::ffff:" + lan + "7.5]:22\n",
		"zone.txt":         "udp " + lan + "7.5%wlp2s0:68\n",
		"two.txt":          "first line\n" + lan + "0.1 and " + lan + "255.255\n",
		"mac-home.sh":      "cd \"" + users + "bob/Repositories/Execution Substrate\"\n",
		"box-home.sh":      "CHECKER=" + home + "bob/Scripts/check.sh\n",
		"start.txt":        home + "bob\n",
		"range.py":         "    \"" + lan + "0.0/16\",\n",
		"examples.md":      "10.0.0.10, 192.0.2.10, 2001:db8::10, 172.17.0.1\n",
		"placeholder.go":   users + "alice/project " + home + "alice/project " + home + "intruder " + home + "go/pkg/mod\n",
		"not-a-home.md":    "/srv" + home + "bob, src" + home + "bob, $HOME/Repositories, " + home + "<name>, \"" + "/home\"\n",
		"not-an-ip.txt":    "version 1" + lan + "7.5 and x" + lan + "7.5\n",
		"binary.tar.gz":    "\x00" + lan + "7.5 " + users + "bob\n",
		"escaped.go":       "regexp.MustCompile(`192\\." + "168\\.7\\.5`)\n",
		"file-url.md":      "[notes](file://" + users + "bob/notes.md)\n",
		"capital.md":       users + "Bob/Repositories\n",
		"near-alice.sh":    home + "alicex/check.sh\n",
		"long-octet.txt":   "build " + lan + "7.1234\n",
		"relative.md":      "see .." + home + "bob\n",
		"escaped-range.py": "PRIVATE = r\"192\\." + "168\\.0\\.0/16\"\n",
	}
	read := func(file string) ([]byte, error) {
		content, ok := sources[file]
		if !ok {
			return nil, fmt.Errorf("no source for %s", file)
		}
		return []byte(content), nil
	}
	cases := []struct {
		file string
		want []string
	}{
		{"address.md", []string{"address.md:1: " + lan + "7.5 is a home-network address"}},
		{"network.go", []string{"network.go:1: " + lan + "7.0/24 is a home-network address"}},
		{"port.txt", []string{"port.txt:1: " + lan + "7.5 is a home-network address"}},
		{"mapped.txt", []string{"mapped.txt:1: " + lan + "7.5 is a home-network address"}},
		{"zone.txt", []string{"zone.txt:1: " + lan + "7.5 is a home-network address"}},
		{"two.txt", []string{"two.txt:2: " + lan + "0.1 is a home-network address", "two.txt:2: " + lan + "255.255 is a home-network address"}},
		{"mac-home.sh", []string{"mac-home.sh:1: " + users + "bob is the home folder of a named account"}},
		{"box-home.sh", []string{"box-home.sh:1: " + home + "bob is the home folder of a named account"}},
		{"start.txt", []string{"start.txt:1: " + home + "bob is the home folder of a named account"}},
		{"range.py", nil},
		{"examples.md", nil},
		{"placeholder.go", nil},
		{"not-a-home.md", nil},
		{"not-an-ip.txt", nil},
		{"binary.tar.gz", nil},
		{"escaped.go", []string{"escaped.go:1: 192\\." + "168\\.7\\.5 is a home-network address"}},
		{"file-url.md", []string{"file-url.md:1: " + users + "bob is the home folder of a named account"}},
		{"capital.md", []string{"capital.md:1: " + users + "Bob is the home folder of a named account"}},
		{"near-alice.sh", []string{"near-alice.sh:1: " + home + "alicex is the home folder of a named account"}},
		{"long-octet.txt", nil},
		{"relative.md", nil},
		{"escaped-range.py", nil},
	}
	for _, tc := range cases {
		got, err := privateDetails([]string{tc.file}, read)
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %d findings %q, want %d", tc.file, len(got), got, len(tc.want))
		}
		for i := range got {
			if !strings.HasPrefix(got[i], tc.want[i]+"; use ") {
				t.Fatalf("%s: finding %d is %q, want it to start with %q", tc.file, i, got[i], tc.want[i]+"; use ")
			}
		}
	}

	// The check names every finding with its next action, and passes a clean
	// file list.
	err := checkPrivateDetails([]string{"examples.md", "address.md", "mac-home.sh"}, read)
	if err == nil {
		t.Fatal("the check passed files with private details")
	}
	for _, want := range []string{
		"public files name private details (AGENTS.md section 8):\n",
		"address.md:1: " + lan + "7.5 is a home-network address; use the example LAN 10.0.0.0/24 or a documentation range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)",
		"mac-home.sh:1: " + users + "bob is the home folder of a named account; use $HOME or a placeholder account (alice)",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("check error %q lacks %q", err, want)
		}
	}
	if err := checkPrivateDetails([]string{"examples.md", "placeholder.go", "range.py"}, read); err != nil {
		t.Fatalf("clean files failed the check: %v", err)
	}
	if _, err := privateDetails([]string{"missing.md"}, read); err == nil {
		t.Fatal("a file that cannot be read must fail the check")
	}
}

// AGENTS.md states the rule this guard holds, with the same placeholder
// accounts in the same order.
func TestAgentsRuleNamesThePrivateDetailsGuard(t *testing.T) {
	t.Parallel()
	agents := mustRead(t, "AGENTS.md")
	accounts := "(`" + strings.Join(placeholderAccountNames, "`, `") + "`)"
	for _, want := range []string{
		"- keep private details of the people and machines that run ES out of the repository, which is public:",
		"a LAN address comes from the example LAN `10.0.0.0/24` (box `10.0.0.10`, operator Mac `10.0.0.20`, gateway `10.0.0.1`) or a documentation range (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), and a home folder is `$HOME` or a placeholder account (`alice`).",
		"A real host's own addresses and paths belong in its settings files, not in the repository.",
		"The guard in `public_files_privacy_test.go` refuses any address in `" + homeNetworkRange + "` other than that range itself, and any `/Users/<name>` or `/home/<name>` path whose name is not a placeholder account " + accounts + "\n",
	} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md lacks %q", want)
		}
	}
}
