package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/contracts/runtimeconfig"
)

type differentialPart struct {
	good []string
	odd  []string
}

var differentialAddressParts = []differentialPart{
	{
		good: []string{"https"},
		odd:  []string{"HTTPS", "http", "HTTP", "httpsx", "", "1https", "h ttps", "ftp"},
	},
	{
		good: []string{"://"},
		odd:  []string{":/", ":", "//", ":///", ":////", "", "://://"},
	},
	{
		good: []string{""},
		odd:  []string{"alice@", "alice:secret@", "@", "user%zz@", "u ser@", "u:p@ss@", "u:p%zz@", "user%20name@", "u%25@", "u%80@"},
	},
	{
		good: []string{
			"vault.example", "v", "v.example", "v_1", "v-1", "192.0.2.10", "[::1]",
			"[2001:db8::10]", "[::ffff:192.0.2.1]", "[::0001]", "[0:0:0:0:0:ffff:192.0.2.1]",
		},
		odd: []string{
			"", "<vault-host>", "v<x", "v>x", "v%zz", "v%20x", "v%41x", "v%3Cx", "v%25x",
			"v%80x", "v%FFx", "v%2Fx", "v[x", "v]x", "v{x}", "v|x", "v^ex", "v`x", "v\\ex",
			"v\"ex", "v\u00a0x", "v\u2028x", "v\u001cx", "[v1.x]", "[::1%eth0]", "[fe80::1%25]",
			"[::1%25eth0]", "[::1%25eth0]:8200]", "[::1", "[192.0.2.1]", "[]", "[::00001]",
			"[::ffff:192.0.02.1]", "[::1]]", "a[b", "a:b",
		},
	},
	{
		good: []string{"", ":8200", ":65535"},
		odd:  []string{":0", ":65536", ":080", ":abc", ":", ":70000", ":8200:8200", ":-1", ": 8200", ":8200]", ":100000"},
	},
	{
		good: []string{"", "/", "/vault", "/vault/", "/v10", "/v1beta", "/v1/vault"},
		odd:  []string{"/v1", "/v1/", "/vault/v1", "/vault/v1/", "/%zz", "/v1%2F", "/a b", "/a\tb", "/%76%31", "/.."},
	},
	{
		good: []string{""},
		odd:  []string{"?x=1", "?", "?&", "?%zz", "?a=b", "??", "?x=%zz"},
	},
	{
		good: []string{""},
		odd:  []string{"#frag", "#", "#%zz", "#frag?x=1", "#a b", "##", "#%41"},
	},
}

var differentialWhitespace = []string{
	" ", "\t", "\n", "\r", "\v", "\f", "\u0085", "\u00a0", "\u1680",
	"\u2000", "\u200a", "\u200b", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000",
	"\u001c", "\u001d", "\u001e", "\u001f",
}

var differentialOddCharacters = []string{
	"%", "[", "]", "{", "}", "|", "^", "`", "\\", "\"", "<", ">", " ", "\t",
	"\u001c", "\u00a0", "\u2028", "%25", ":", "@", "?", "#", "/", "\u0085",
}

// differentialAddresses puts together addresses from good and odd parts with
// a fixed seed, and reports how many parts of each address are odd.
func differentialAddresses(randSource *rand.Rand, count int) ([]string, []int) {
	addresses := make([]string, 0, count)
	oddCounts := make([]int, 0, count)
	goodParts := make([]string, len(differentialAddressParts))
	for i, part := range differentialAddressParts {
		goodParts[i] = part.good[0]
	}
	for i, part := range differentialAddressParts {
		for _, odd := range part.odd {
			parts := append([]string(nil), goodParts...)
			parts[i] = odd
			addresses = append(addresses, strings.Join(parts, ""))
			oddCounts = append(oddCounts, 1)
		}
	}
	goodAddress := strings.Join(goodParts, "")
	for _, whitespace := range differentialWhitespace {
		addresses = append(addresses, whitespace+goodAddress)
		oddCounts = append(oddCounts, 1)
		addresses = append(addresses, goodAddress+whitespace)
		oddCounts = append(oddCounts, 1)
	}
	for len(addresses) < count {
		parts := make([]string, len(differentialAddressParts))
		oddParts := 0
		for i, part := range differentialAddressParts {
			odd := randSource.Intn(100) < 30
			if odd {
				parts[i] = part.odd[randSource.Intn(len(part.odd))]
				oddParts++
				continue
			}
			parts[i] = part.good[randSource.Intn(len(part.good))]
		}
		address := strings.Join(parts, "")
		if randSource.Intn(100) < 12 {
			position := randSource.Intn(len(address) + 1)
			character := differentialOddCharacters[randSource.Intn(len(differentialOddCharacters))]
			address = address[:position] + character + address[position:]
			oddParts++
		}
		prefix := ""
		suffix := ""
		if randSource.Intn(100) < 25 {
			prefix = differentialWhitespace[randSource.Intn(len(differentialWhitespace))]
			oddParts++
		}
		if randSource.Intn(100) < 25 {
			suffix = differentialWhitespace[randSource.Intn(len(differentialWhitespace))]
			if prefix == "" {
				oddParts++
			}
		}
		addresses = append(addresses, prefix+address+suffix)
		oddCounts = append(oddCounts, oddParts)
	}
	return addresses, oddCounts
}

func runDifferentialAddressValidator(t *testing.T, addresses []string) []string {
	t.Helper()
	encoded, err := json.Marshal(addresses)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "python3", "-I", repoPath("scripts/internal/workload_zone_vault_address.py"))
	command.Dir = executionSubstrateRepoRoot
	command.Env = os.Environ()
	command.Stdin = bytes.NewReader(encoded)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("workload_zone_vault_address.py: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	if ctx.Err() != nil {
		t.Fatalf("workload_zone_vault_address.py did not finish within 60 s: %v", ctx.Err())
	}
	if strings.Contains(stderr.String(), "Traceback") {
		t.Fatalf("workload_zone_vault_address.py printed a traceback:\n%s", stderr.String())
	}
	var errors []string
	if err := json.Unmarshal(stdout.Bytes(), &errors); err != nil {
		t.Fatalf("decode workload_zone_vault_address.py answer: %v\n%s", err, stdout.String())
	}
	if len(errors) != len(addresses) {
		t.Fatalf("workload_zone_vault_address.py returned %d answers for %d addresses", len(errors), len(addresses))
	}
	return errors
}

// TestBringupWorkloadZoneVaultAddressDifferential compares ES's address
// validation with the validation the bring-up check uses for a fixed seed's
// generated addresses. Both implementations must accept or refuse each
// address alike, and when only one part of an address is odd they must also
// give the same sentence. The test runs the Python validator once for all
// addresses.
func TestBringupWorkloadZoneVaultAddressDifferential(t *testing.T) {
	const (
		addressCount          = 4000
		minimumAccepted       = 20
		minimumSentenceCount  = 20
		differentialSeedValue = 17
	)
	randSource := rand.New(rand.NewSource(differentialSeedValue))
	addresses, oddCounts := differentialAddresses(randSource, addressCount)
	valid := runtimeconfig.WorkloadZoneVaultConfig{
		AuthMount:   "jwt",
		AuthRole:    "service_execution",
		JWTAudience: "vault",
	}
	goErrors := make([]string, len(addresses))
	for i, address := range addresses {
		config := valid
		config.Address = address
		if err := config.Validate(); err != nil {
			goErrors[i] = err.Error()
		}
	}
	pythonErrors := runDifferentialAddressValidator(t, addresses)
	goCounts := map[string]int{}
	pythonCounts := map[string]int{}
	for i, address := range addresses {
		goError := goErrors[i]
		pythonError := pythonErrors[i]
		if (goError == "") != (pythonError == "") {
			t.Fatalf("address %q: ES validation returned %q, bring-up validation returned %q", address, goError, pythonError)
		}
		if oddCounts[i] == 1 && goError != pythonError {
			t.Fatalf("address %q has one odd part: ES validation returned %q, bring-up validation returned %q",
				address, goError, pythonError)
		}
		goCounts[goError]++
		pythonCounts[pythonError]++
	}
	if got := goCounts[""]; got < minimumAccepted {
		t.Fatalf("ES accepted %d addresses, want at least %d: %v", got, minimumAccepted, goCounts)
	}
	if got := pythonCounts[""]; got < minimumAccepted {
		t.Fatalf("bring-up accepted %d addresses, want at least %d: %v", got, minimumAccepted, pythonCounts)
	}
	for sentence, count := range goCounts {
		if sentence != "" && count < minimumSentenceCount {
			t.Fatalf("ES refused %d addresses for %q, want at least %d: %v", count, sentence, minimumSentenceCount, goCounts)
		}
	}
	for sentence, count := range pythonCounts {
		if sentence != "" && count < minimumSentenceCount {
			t.Fatalf("bring-up refused %d addresses for %q, want at least %d: %v", count, sentence, minimumSentenceCount, pythonCounts)
		}
	}
	t.Logf("accepted=%d refused=%d ES sentences=%v bring-up sentences=%v",
		goCounts[""], len(addresses)-goCounts[""], goCounts, pythonCounts)
}
