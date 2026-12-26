package admission

import (
	"errors"
	"strings"
	"testing"
)

func sameStableMountTableReading(first, second string) bool {
	return first == second
}

func newStableMountTableReader(readings []string, errorAt int, readErr error) (func() (string, error), *int) {
	calls := 0
	return func() (string, error) {
		calls++
		if calls == errorAt {
			return "unexpected stable mount table data", readErr
		}
		if calls > len(readings) {
			return "", errors.New("stable mount table fixture read past its readings")
		}
		return readings[calls-1], nil
	}, &calls
}

func TestStableMountTableTakesFirstAdjacentEqualPair(t *testing.T) {
	for _, test := range []struct {
		name     string
		readings []string
		want     string
		calls    int
	}{
		{name: "equal at once", readings: []string{"same", "same"}, want: "same", calls: 2},
		{name: "different once then equal", readings: []string{"first", "second", "second"}, want: "second", calls: 3},
		{name: "equal only in fourth and fifth", readings: []string{"first", "second", "third", "fourth", "fourth"}, want: "fourth", calls: 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			read, calls := newStableMountTableReader(test.readings, 0, nil)
			changed := errors.New("stable mount table changed during acquisition")
			got, err := readStableMountTable(read, sameStableMountTableReading, changed)
			if err != nil {
				t.Fatalf("stable mount table read failed: %v", err)
			}
			if got != test.want || *calls != test.calls {
				t.Fatalf("stable mount table value=%q calls=%d, want value=%q calls=%d", got, *calls, test.want, test.calls)
			}
		})
	}
}

func TestStableMountTableRefusesWithoutAdjacentEqualReadings(t *testing.T) {
	for _, test := range []struct {
		name     string
		readings []string
	}{
		{name: "never equal", readings: []string{"first", "second", "third", "fourth", "fifth"}},
		{name: "first and third equal only", readings: []string{"same", "other", "same", "different", "same"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			read, calls := newStableMountTableReader(test.readings, 0, nil)
			changed := errors.New("stable mount table changed during acquisition")
			got, err := readStableMountTable(read, sameStableMountTableReading, changed)
			t.Logf("stable mount table refusal: %v", err)
			if err != changed {
				t.Fatalf("stable mount table error = %v, want %v", err, changed)
			}
			if got != "" || *calls != 5 {
				t.Fatalf("stable mount table value=%q calls=%d, want empty value and 5 calls", got, *calls)
			}
		})
	}
}

func TestStableMountTableReturnsReadErrorWithoutReadingAgain(t *testing.T) {
	for _, test := range []struct {
		name     string
		readings []string
		errorAt  int
	}{
		{name: "first reading", errorAt: 1},
		{name: "second reading", readings: []string{"first"}, errorAt: 2},
		{name: "fourth reading", readings: []string{"first", "second", "third"}, errorAt: 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			readErr := errors.New("stable mount table read failed")
			read, calls := newStableMountTableReader(test.readings, test.errorAt, readErr)
			got, err := readStableMountTable(read, sameStableMountTableReading, errors.New("stable mount table changed during acquisition"))
			t.Logf("stable mount table read error: %v", err)
			if err != readErr {
				t.Fatalf("stable mount table error = %v, want %v", err, readErr)
			}
			if got != "" || *calls != test.errorAt {
				t.Fatalf("stable mount table value=%q calls=%d, want empty value and %d calls", got, *calls, test.errorAt)
			}
		})
	}
}

func TestStableMountTableReturnsWholeChangedMessageWithoutAdjacentEqualReadings(t *testing.T) {
	read, calls := newStableMountTableReader([]string{"first", "second", "third", "fourth", "fifth"}, 0, nil)
	changed := errors.New("mountinfo changed during acquisition")
	got, err := readStableMountTable(read, sameStableMountTableReading, changed)
	t.Logf("stable mount table refusal: %v", err)
	const want = "mountinfo changed during acquisition"
	if err == nil || err.Error() != want {
		t.Fatalf("stable mount table error = %v, want the whole message %q", err, want)
	}
	if got != "" || *calls != 5 {
		t.Fatalf("stable mount table value=%q calls=%d, want empty value and 5 calls", got, *calls)
	}
}

func TestStableMountTableLinuxMountInfoRefusalMessage(t *testing.T) {
	source := mustReadAdmissionSource(t, "execution_roots_linux.go")
	const want = "mountinfo changed during acquisition"
	if !strings.Contains(source, want) {
		t.Fatalf("execution_roots_linux.go does not refuse changed mountinfo with %q", want)
	}
}
