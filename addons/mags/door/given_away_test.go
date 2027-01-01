package door

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

const addonsPage = ".docs/system_overview/addons.md"

// The contract page says what another run gets for the identity of a run. Each
// line of its table happens here.
func TestARunIdentityThatWasGivenAway(t *testing.T) {
	t.Parallel()

	first := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 50000}
	other := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 50000}
	// Each says whether the other run is served.
	scenarios := map[string]func(f *fixture, serves func(net.Addr) bool) bool{
		"has used the add-on": func(_ *fixture, serves func(net.Addr) bool) bool {
			return serves(first) && serves(other)
		},
		"has used it and has ended, and the other run was given its address": func(f *fixture, serves func(net.Addr) bool) bool {
			used := serves(first)
			f.platform.set(func() { f.platform.err = errors.New("nobody says that the run has ended") })
			return used && serves(first)
		},
		"has not used it yet, and calls later": func(_ *fixture, serves func(net.Addr) bool) bool {
			return serves(other) && !serves(first) && serves(other)
		},
		"never uses it": func(_ *fixture, serves func(net.Addr) bool) bool {
			return serves(other)
		},
	}

	table := testutil.Section(t, testutil.Read(t, addonsPage), "| The first run | Is the other run served? | Does it show? |\n| --- | --- | --- |\n", "\n\n")
	rows := strings.Split(table, "\n")[2:]
	if len(rows) != len(scenarios) {
		t.Errorf("the page has %d lines, and this test %d", len(rows), len(scenarios))
	}
	for _, row := range rows {
		cells := strings.Split(strings.Trim(row, "| "), " | ")
		scenario, known := scenarios[cells[0]]
		if !known || len(cells) != 3 {
			t.Errorf("no test for the line %q", row)
			continue
		}
		t.Run(cells[0], func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			refused := map[net.Addr]bool{}
			served := scenario(f, func(from net.Addr) bool {
				f.comeFrom(from)
				status, _, body, err := f.do(f.request(strings.NewReader(smallBody)))
				if err == nil && status == 403 && strings.Contains(body, runIdentityRefused+": ") && strings.Contains(body, "at another address") {
					refused[from] = true
				} else if err != nil || status != 200 {
					t.Fatalf("from %v: %d %s, %v", from, status, body, err)
				}
				return status == 200
			})
			if strings.HasPrefix(cells[1], "Yes") != served {
				t.Errorf("the other run is served: %v; the page says %q", served, cells[1])
			}
			shows := "It can stay unseen: nobody is refused"
			switch {
			case refused[first] && refused[other]:
				t.Errorf("both runs are refused; the page says %q", cells[2])
			case refused[first]:
				shows = "Once it calls: the add-on refuses the first run and says why"
			case refused[other]:
				shows = "Yes: the add-on refuses the other run and says why"
			}
			if says, _, _ := strings.Cut(cells[2], ". "); says != shows {
				t.Errorf("refused %v, so the page has to say %q; it says %q", refused, shows, says)
			}
			ledger, err := os.ReadFile(f.ledgerPath())
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(cells[2], "record has the other run's address") && !strings.Contains(string(ledger), other.IP.String()) {
				t.Errorf("the ledger %s; the page says %q", ledger, cells[2])
			}
		})
	}
}
