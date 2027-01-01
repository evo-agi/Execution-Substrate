package spend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
)

// schema names the format of a file
// (.docs/system_overview/naming.md, section 5).
type schema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ledgerSchema is the format of a ledger.
var ledgerSchema = schema{Name: "model-access-governance.spend-ledger", Version: "v1"}

// timeLayout is the form of every time in a ledger.
const timeLayout = "2006-01-02T15:04:05Z"

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

const (
	// MaxLineBytes is the most that one line of a ledger takes, its newline
	// included.
	MaxLineBytes = 2 << 10
	// MaxRequests is how many requests of one run can have a line, refused
	// ones included.
	MaxRequests = 10_000
	// MaxLedgerBytes is the most that the ledger of one run can take: its
	// first line, and two lines for each request.
	MaxLedgerBytes = (2*MaxRequests + 1) * MaxLineBytes
)

// header is the first line of a ledger.
type header struct {
	Schema schema    `json:"schema"`
	Run    headerRun `json:"run"`
	Scope  string    `json:"scope"`
	// ExpiresAt is the time by which the run has ended at the latest.
	ExpiresAt string `json:"expires_at"`
}

type headerRun struct {
	ID string `json:"id"`
	// Address is where the first request of the run came from.
	Address netip.Addr `json:"address"`
}

const (
	eventReserved = "reserved"
	eventEnded    = "ended"
	eventRefused  = "refused"
)

// line is every line of a ledger but the first. A field that its event does
// not use is absent.
type line struct {
	Event   string `json:"event"`
	Request int    `json:"request"`

	StartedAt    string `json:"started_at,omitempty"`
	DurationMS   *int64 `json:"duration_ms,omitempty"`
	ModelAPI     string `json:"model_api,omitempty"`
	Path         string `json:"path,omitempty"`
	Model        string `json:"model,omitempty"`
	RequestBytes *int64 `json:"request_bytes,omitempty"`

	ReservedUSD *money.Amount `json:"reserved_usd,omitempty"`

	Status        int                   `json:"status,omitempty"`
	Refusal       string                `json:"refusal,omitempty"`
	ResponseBytes *int64                `json:"response_bytes,omitempty"`
	Vendor        *vendorAnswer         `json:"vendor,omitempty"`
	Tokens        *modelapi.TokenCounts `json:"tokens,omitempty"`
	ChargedUSD    *money.Amount         `json:"charged_usd,omitempty"`
	// EndsBudget says why this request ended the run's budget.
	EndsBudget string `json:"ends_budget,omitempty"`
}

// vendorAnswer is what the vendor's answer says about itself.
type vendorAnswer struct {
	Model     string `json:"model,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

func encodeLine(value any) ([]byte, error) {
	encoded, _ := json.Marshal(value) // The types of a ledger always encode.
	encoded = append(encoded, '\n')
	if len(encoded) > MaxLineBytes {
		return nil, fmt.Errorf("a ledger line of %d bytes is longer than %d", len(encoded), MaxLineBytes)
	}
	return encoded, nil
}

// vendorText is what a value from the vendor must look like to go into a
// ledger. Any other is left out.
var vendorText = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func recordableVendorText(text string) string {
	if !vendorText.MatchString(text) {
		return ""
	}
	return text
}

func recordableVendor(model, requestID string) *vendorAnswer {
	answer := vendorAnswer{Model: recordableVendorText(model), RequestID: recordableVendorText(requestID)}
	if answer == (vendorAnswer{}) {
		return nil
	}
	return &answer
}

// account is what a ledger adds up to.
type account struct {
	address  netip.Addr           // of the run
	requests int                  // the number of the last request
	spent    money.Amount         // the charges of ended requests
	open     map[int]money.Amount // the reservations of requests without an end
	ended    bool                 // a request ended the budget
}

func (a *account) committed() money.Amount {
	total := a.spent
	for _, reserved := range a.open {
		total += reserved
	}
	return total
}

// full reports whether no further request can have a line.
func (a *account) full() bool { return a.requests >= MaxRequests }

// apply adds one line to the account and refuses a line that no ledger of
// MAGS holds at this place.
func (a *account) apply(l line) error {
	switch l.Event {
	case eventReserved, eventRefused:
		if l.Request != a.requests+1 {
			return fmt.Errorf("request %d follows request %d", l.Request, a.requests)
		}
		a.requests = l.Request
		if l.Event == eventRefused {
			return nil
		}
		if l.ReservedUSD == nil {
			return fmt.Errorf("the reservation of request %d has no amount", l.Request)
		}
		a.open[l.Request] = *l.ReservedUSD
		return nil
	case eventEnded:
		if _, reserved := a.open[l.Request]; !reserved {
			return fmt.Errorf("request %d ends without an open reservation", l.Request)
		}
		if l.ChargedUSD == nil {
			return fmt.Errorf("the end of request %d has no charge", l.Request)
		}
		delete(a.open, l.Request)
		a.spent += *l.ChargedUSD
		a.ended = a.ended || l.EndsBudget != ""
		return nil
	default:
		return fmt.Errorf("event %q is unknown", l.Event)
	}
}

// readHeader reads the first line of a ledger.
func readHeader(text []byte) (first header, expiresAt time.Time, err error) {
	if err := decodeLine(text, &first); err != nil {
		return header{}, time.Time{}, fmt.Errorf("line 1: %w", err)
	}
	if first.Schema != ledgerSchema {
		return header{}, time.Time{}, fmt.Errorf("line 1: the format %s/%s is unknown", first.Schema.Name, first.Schema.Version)
	}
	expiresAt, err = time.Parse(timeLayout, first.ExpiresAt)
	if err != nil || formatTime(expiresAt) != first.ExpiresAt {
		return header{}, time.Time{}, errors.New("line 1: expires_at is no time in UTC and whole seconds")
	}
	return first, expiresAt, nil
}

// readLedger adds up a ledger. It returns the bytes that count: all of them
// but a last line that a crash cut off, which is the only damage it accepts.
func readLedger(content []byte, runID, scope string) (*account, []byte, error) {
	whole := content[:bytes.LastIndexByte(content, '\n')+1]
	result := &account{open: map[int]money.Amount{}}
	if len(content)-len(whole) >= MaxLineBytes {
		return nil, nil, errors.New("its last line is longer than any that MAGS writes")
	}
	number := 0
	for rest := whole; len(rest) > 0; {
		end := bytes.IndexByte(rest, '\n') + 1
		text := rest[:end]
		rest = rest[end:]
		number++
		if number == 1 {
			first, _, err := readHeader(text)
			if err != nil {
				return nil, nil, err
			}
			if first.Run.ID != runID || first.Scope != scope {
				return nil, nil, errors.New("line 1: it belongs to another run or scope")
			}
			if !first.Run.Address.IsValid() {
				return nil, nil, errors.New("line 1: it names no address of the run")
			}
			result.address = first.Run.Address
			continue
		}
		var next line
		if err := decodeLine(text, &next); err != nil {
			return nil, nil, fmt.Errorf("line %d: %w", number, err)
		}
		if err := result.apply(next); err != nil {
			return nil, nil, fmt.Errorf("line %d: %w", number, err)
		}
	}
	if number == 0 {
		return nil, nil, errors.New("it has no first line")
	}
	return result, whole, nil
}

// decodeLine accepts exactly the bytes that encodeLine writes, so no damage
// inside a line passes for another value.
func decodeLine(text []byte, target any) error {
	if err := json.Unmarshal(text, target); err != nil {
		return err
	}
	if again, _ := encodeLine(target); !bytes.Equal(again, text) {
		return errors.New("it is not a line that MAGS writes")
	}
	return nil
}
