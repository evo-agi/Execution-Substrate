package spend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"execution-substrate/es/contract"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
)

// LedgerSchema is the format of a ledger.
var LedgerSchema = contract.Schema{Name: "execution-substrate.model-spend-ledger", Version: "v1"}

const (
	// MaxLineBytes is the most that one line of a ledger takes, its newline
	// included.
	MaxLineBytes = 2 << 10
	// MaxRequests is how many requests one run may make, refused ones
	// included.
	MaxRequests = 10_000
	// MaxLedgerBytes is the most that the ledger of one run can take: its
	// first line, and two lines for each request.
	MaxLedgerBytes = (2*MaxRequests + 1) * MaxLineBytes
)

// header is the first line of a ledger.
type header struct {
	Schema contract.Schema `json:"schema"`
	Run    headerRun       `json:"run"`
	Lane   string          `json:"lane"`
}

type headerRun struct {
	ID string `json:"id"`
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
	// EndsAllowance says why this request ended the run's allowance.
	EndsAllowance string `json:"ends_allowance,omitempty"`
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
	requests int                  // the number of the last request
	spent    money.Amount         // the charges of ended requests
	open     map[int]money.Amount // the reservations of requests without an end
	ended    bool                 // a request ended the allowance
}

func (a *account) committed() money.Amount {
	total := a.spent
	for _, reserved := range a.open {
		total += reserved
	}
	return total
}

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
		a.ended = a.ended || l.EndsAllowance != ""
		return nil
	default:
		return fmt.Errorf("event %q is unknown", l.Event)
	}
}

// readLedger adds up a ledger. It returns the bytes that count: all of them
// but a last line that a crash cut off, which is the only damage it accepts.
func readLedger(content []byte, runID, lane string) (*account, []byte, error) {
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
			var first header
			if err := decodeLine(text, &first); err != nil {
				return nil, nil, fmt.Errorf("line 1: %w", err)
			}
			if first.Schema != LedgerSchema {
				return nil, nil, fmt.Errorf("line 1: the format %s/%s is unknown", first.Schema.Name, first.Schema.Version)
			}
			if first.Run.ID != runID || first.Lane != lane {
				return nil, nil, errors.New("line 1: it belongs to another run or lane")
			}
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
