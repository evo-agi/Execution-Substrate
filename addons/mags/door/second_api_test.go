package door

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/vendorclient/standin"
)

// madeUp is a model API that no vendor has. It differs from the first one in
// everything that package modelapi leaves to an implementation. The tests here
// show that the steps of the door need no change for a second vendor.
type madeUp struct{}

const (
	madeUpKey  = "key-of-the-made-up-vendor"
	madeUpBody = `{"engine":"engine-1","ask":"Hello"}`
)

func (madeUp) Name() string { return "made-up" }

func (madeUp) Identity(header http.Header) (string, bool) {
	values := header.Values("Made-Up-Key")
	return header.Get("Made-Up-Key"), len(values) == 1
}

func (madeUp) OnList(r *http.Request) (string, error) {
	if r.Method != http.MethodPut || r.RequestURI != "/ask" {
		return "", errors.New("only PUT /ask is on the closed list")
	}
	return "/ask", nil
}

func (madeUp) Check(_ *http.Request, body []byte) (modelapi.Request, error) {
	var request struct{ Engine, Ask string }
	if err := json.Unmarshal(body, &request); err != nil {
		return modelapi.Request{}, errors.New("the body is no JSON object")
	}
	return modelapi.Request{
		Model: request.Engine, TextBytes: int64(len(body)),
		URL: "https://" + standin.Host + "/v9/ask", Header: http.Header{"Made-Up-Version": {"9"}},
	}, nil
}

// PriceOf charges a thousandth of a dollar for each token of input and the
// double for output.
func (madeUp) PriceOf(model string, now time.Time) (modelapi.ModelPrice, error) {
	return modelapi.PriceOf([]modelapi.ModelPrice{{
		Model: "engine-1", ContextTokens: 1000, MaxOutputTokens: 10, ValidUntil: now.Add(time.Hour),
		Tiers: []modelapi.PriceTier{{Prices: modelapi.TokenPrices{Input: 1_000_000, Output: 2_000_000}}},
	}}, model, now)
}

func (madeUp) CheckKey(key string) error {
	if key != madeUpKey {
		return errors.New("it is another key")
	}
	return nil
}

func (madeUp) SetKey(header http.Header, key string) { header.Set("Made-Up-Key", key) }

func (madeUp) AnswerHeader(vendor http.Header) http.Header {
	return http.Header{"Made-Up-Answer": vendor.Values("Made-Up-Answer")}
}

func (madeUp) RequestID(vendor http.Header) string { return vendor.Get("Made-Up-Answer") }

func (madeUp) NewMeter(model string) modelapi.Meter { return &madeUpMeter{model: model} }

func (madeUp) WriteError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, "made-up error: %s", message)
}

// madeUpMeter reads an answer such as "in 3 out 4.".
type madeUpMeter struct {
	bytes.Buffer
	model string
}

func (m *madeUpMeter) Complete() bool { return strings.HasSuffix(m.String(), ".") }

func (m *madeUpMeter) Reading() modelapi.Reading {
	reading := modelapi.Reading{VendorModel: m.model, Complete: m.Complete()}
	if _, err := fmt.Sscanf(m.String(), "in %d out %d.", &reading.Tokens.Input, &reading.Tokens.Output); err != nil {
		reading.Unclear = "the answer names no counts"
	}
	return reading
}

func withMadeUp(f *fixture) {
	f.scope.ModelAPIs = append(f.scope.ModelAPIs, Access{API: madeUp{}, KeyName: "made-up", Models: []string{"engine-1", "engine-2"}})
	f.keys.PutSecret("made-up", madeUpKey)
}

func (f *fixture) madeUpRequest(body string) *http.Request {
	f.t.Helper()
	r, err := http.NewRequestWithContext(f.t.Context(), http.MethodPut, "http://"+f.address+"/ask", strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	r.Header.Set("Made-Up-Key", f.identity)
	return r
}

func TestASecondModelAPI(t *testing.T) {
	t.Parallel()

	f := newFixture(t, withMadeUp)
	f.answerWith(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v9/ask" {
			w.Header().Set("Made-Up-Answer", "a7")
			_, _ = io.WriteString(w, "in 3 out 4.")
			return
		}
		streams(startEvent+deltaEvent+stopEvent)(w, r)
	})
	request := f.madeUpRequest(madeUpBody)
	// The closed lists say which API a request is for, not the header.
	request.Header.Set("X-Api-Key", f.identity)
	status, header, body, err := f.do(request)
	if err != nil || status != 200 || body != "in 3 out 4." || header.Get("Made-Up-Answer") != "a7" {
		t.Fatalf("%d %v %s, %v", status, header, body, err)
	}
	if sent := f.requests()[0]; sent.Method != http.MethodPost || sent.Header.Get("Made-Up-Key") != madeUpKey || sent.Header.Get("Made-Up-Version") != "9" || sent.Header.Get("X-Api-Key") != "" || f.bodies[0] != madeUpBody {
		t.Errorf("the vendor got %s %v with %s", sent.Method, sent.Header, f.bodies[0])
	}
	// 35 bytes and 10 tokens of output are reserved, 3 and 4 are charged.
	records := f.ledger()
	if len(records) != 2 || records[0].ModelAPI != "made-up" || records[0].Path != "/ask" || records[0].Model != "engine-1" || records[0].ReservedUSD != "0.055000000" ||
		records[1].ChargedUSD != "0.011000000" || records[1].Vendor.Model != "engine-1" || records[1].Vendor.RequestID != "a7" {
		t.Errorf("ledger %+v", records)
	}

	// The first API is still there, in the same ledger.
	if status, _, _, err := f.do(f.request(strings.NewReader(smallBody))); err != nil || status != 200 {
		t.Errorf("the first model API: %d, %v", status, err)
	}
	if got := f.last(2); got.ChargedUSD != charged {
		t.Errorf("ledger line %+v", got)
	}
}

func TestBothModelAPIsShareTheCap(t *testing.T) {
	t.Parallel()

	f := newFixture(t, withMadeUp, func(f *fixture) { f.scope.MaxRunSpend = 60_000_000 })
	f.answerWith(streams("no counts"))
	if status, _, _, err := f.do(f.madeUpRequest(madeUpBody)); err != nil || status != 200 {
		t.Fatalf("%d, %v", status, err)
	}
	if got := f.last(1); got.ChargedUSD != "0.055000000" {
		t.Errorf("ledger line %+v", got)
	}
	f.refuses("the other model API", f.request(strings.NewReader(smallBody)), 403, "permission_error", spendLimitReached)
}

// Each refusal comes in the form of the API that the run speaks.
func TestRefusalsOfASecondModelAPI(t *testing.T) {
	t.Parallel()

	f := newFixture(t, withMadeUp)
	for _, test := range []struct {
		name   string
		change func(*http.Request)
		body   string
		status int
		code   string
	}{
		{"another path", func(r *http.Request) { r.URL.Path = "/other" }, madeUpBody, 400, requestNotSupported},
		{"the path of the other API", func(r *http.Request) { r.Method, r.URL.Path = "GET", "/v1/messages" }, "", 400, requestNotSupported},
		{"no JSON", nil, "x", 400, requestNotSupported},
		{"another model", nil, `{"engine":"claude-sonnet-5-5"}`, 403, modelNotAllowed},
		{"a model without a price", nil, `{"engine":"engine-2"}`, 403, modelNotAllowed},
		{"another run identity", func(r *http.Request) { r.Header.Set("Made-Up-Key", "another.identity") }, madeUpBody, 403, runIdentityRefused},
	} {
		r := f.madeUpRequest(test.body)
		if test.change != nil {
			test.change(r)
		}
		if status, _, body, err := f.do(r); err != nil || status != test.status || !strings.HasPrefix(body, "made-up error: "+test.code+": ") {
			t.Errorf("%s: %d %s, %v", test.name, status, body, err)
		}
	}
	if len(f.requests()) != 0 {
		t.Errorf("%d requests went to the vendor", len(f.requests()))
	}
	// Without an identity, the first API of the scope gives the form.
	r := f.madeUpRequest(madeUpBody)
	r.Header.Del("Made-Up-Key")
	r.URL.Path = "/other"
	f.refuses("nothing that names an API", r, 403, "permission_error", runIdentityRefused)
	r = f.request(strings.NewReader(smallBody))
	r.Header.Del("X-Api-Key")
	r.Header.Set("Made-Up-Key", f.identity)
	f.refuses("a request to the first API with the header of the second", r, 403, "permission_error", runIdentityRefused)
}
