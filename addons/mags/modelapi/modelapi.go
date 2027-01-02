// Package modelapi is what MAGS has to know about a vendor's model API, and
// what a request to one costs
// (.docs/system_overview/model_access_governance.md, sections 5 and 6).
//
// Package door takes the steps of a request with this interface alone. So one
// more vendor is one more implementation, and no change to those steps.
package modelapi

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"execution-substrate/addons/mags/money"
)

// API is one vendor's model API.
type API interface {
	// Name is what a scope calls it in "api".
	Name() string
	// Identity returns the run identity from the headers in which the vendor
	// accepts a key. It reports false unless the identity is there exactly
	// once.
	Identity(header http.Header) (string, bool)
	// OnList returns the path of a request whose method, path and query
	// string are on the closed list, and an error for every other.
	OnList(r *http.Request) (path string, err error)
	// Check holds the headers and the body of a request to the closed list.
	// An error says in one line what the list does not hold.
	Check(r *http.Request, body []byte) (Request, error)
	// PriceOf returns the row of a model that is valid at now.
	PriceOf(model string, now time.Time) (ModelPrice, error)
	// CheckKey refuses what is not a key of this API. The error holds no
	// part of it.
	CheckKey(key string) error
	// SetKey puts the vendor key where the vendor wants it.
	SetKey(header http.Header, key string)
	// AnswerHeader is the part of the vendor's headers that goes back to the
	// run.
	AnswerHeader(vendor http.Header) http.Header
	// RequestID is the vendor's own name for a request, from the headers of
	// its answer, or empty.
	RequestID(vendor http.Header) string
	// NewMeter reads the cost from an answer to a request for model.
	NewMeter(model string) Meter
	// WriteError answers a request with an error in the vendor's format.
	WriteError(w http.ResponseWriter, status int, message string)
}

// Request is a request that the closed list holds.
type Request struct {
	Model string
	// MaxOutputTokens is the request's own limit, or 0 when it has none.
	MaxOutputTokens int64
	Tools           bool
	// TextBytes bounds the tokens of what the run sent.
	TextBytes int64
	// URL is where the vendor takes it. It is a constant of the code.
	URL string
	// Header is what goes on to the vendor, without the vendor key.
	Header http.Header
}

// Meter reads what an answer costs as it passes through.
type Meter interface {
	// Write never fails: what the meter cannot read makes the cost unclear.
	io.Writer
	// AtEnd reports whether what was written so far is a whole answer. Any
	// byte more makes its cost unclear.
	AtEnd() bool
	// Reading returns what the answer has said so far.
	Reading() Reading
}

// Reading is what the vendor's answer says about its cost.
type Reading struct {
	// VendorModel is the model that the answer names.
	VendorModel string
	// Tokens are the vendor's counts so far. The answer cost at least that.
	Tokens TokenCounts
	// Complete says that the answer came to its end, so that no higher count
	// follows.
	Complete bool
	// Unclear says why the counts do not settle the cost, or is empty.
	Unclear string
	// UnknownPrice names a price that the price table does not hold, or is
	// empty.
	UnknownPrice string
}

// TokenPrices are the prices of one token of each kind.
type TokenPrices struct {
	Input        money.Amount // input that no cache holds
	CacheWrite5m money.Amount // input written to the vendor's cache for 5 minutes
	CacheWrite1h money.Amount // input written to the vendor's cache for 1 hour
	CacheRead    money.Amount // input read from the vendor's cache
	Output       money.Amount
}

// PriceTier holds the prices of a request whose input, of every kind
// together, is above AbovePromptTokens tokens.
type PriceTier struct {
	AbovePromptTokens int64
	Prices            TokenPrices
}

// ModelPrice is one row of a price table.
type ModelPrice struct {
	Model string
	// Tiers start at 0 tokens and rise.
	Tiers []PriceTier
	// ContextTokens is the most input a request can hold.
	ContextTokens int64
	// MaxOutputTokens is the most the model can write in one answer.
	MaxOutputTokens int64
	// AddedTokens is what the vendor adds to every request on its own.
	AddedTokens int64
	// ToolPromptTokens is what the vendor adds to a request that offers the
	// model tools of the client.
	ToolPromptTokens int64
	// ValidUntil is the first moment at which the row no longer counts.
	ValidUntil time.Time
}

// PriceOf finds the row of a model that is valid at now. An implementation of
// API calls it with its own price table.
func PriceOf(table []ModelPrice, model string, now time.Time) (ModelPrice, error) {
	at := slices.IndexFunc(table, func(row ModelPrice) bool { return row.Model == model })
	if at < 0 {
		return ModelPrice{}, fmt.Errorf("model %q is not in the price table: use a model that is", model)
	}
	if row := table[at]; now.Before(row.ValidUntil) {
		return row, nil
	}
	return ModelPrice{}, fmt.Errorf("the price of model %q was valid until %s: use a MAGS with a newer price table", model, table[at].ValidUntil.Format(time.DateOnly))
}

// Reservation is the most that a request can cost. textBytes bounds the
// tokens of what the run sent, one for each byte; maxOutputTokens is the
// request's own limit, or 0 when it has none. Input counts at the price of a
// 5-minute cache write when that is the higher one. No closed list has a
// request that can ask for an hour.
func (p ModelPrice) Reservation(textBytes int64, tools bool, maxOutputTokens int64) money.Amount {
	input := textBytes + p.AddedTokens
	if tools {
		input += p.ToolPromptTokens
	}
	input = min(input, p.ContextTokens)
	output := maxOutputTokens
	if output == 0 {
		output = p.MaxOutputTokens
	}
	var most money.Amount
	for _, tier := range p.Tiers {
		if input > tier.AbovePromptTokens {
			most = max(most, money.Amount(input)*max(tier.Prices.Input, tier.Prices.CacheWrite5m)+money.Amount(output)*tier.Prices.Output)
		}
	}
	return most
}

// TokenCounts are the vendor's own counts of one request.
type TokenCounts struct {
	Input        int64 `json:"input_tokens"`
	CacheWrite5m int64 `json:"cache_write_5m_tokens"`
	CacheWrite1h int64 `json:"cache_write_1h_tokens"`
	CacheRead    int64 `json:"cache_read_tokens"`
	Output       int64 `json:"output_tokens"`
}

// Charge is the cost of a request with the vendor's counts.
func (p ModelPrice) Charge(tokens TokenCounts) money.Amount {
	prices := p.Tiers[0].Prices
	for _, tier := range p.Tiers {
		if tokens.Input+tokens.CacheWrite5m+tokens.CacheWrite1h+tokens.CacheRead > tier.AbovePromptTokens {
			prices = tier.Prices
		}
	}
	return money.Amount(tokens.Input)*prices.Input +
		money.Amount(tokens.CacheWrite5m)*prices.CacheWrite5m +
		money.Amount(tokens.CacheWrite1h)*prices.CacheWrite1h +
		money.Amount(tokens.CacheRead)*prices.CacheRead +
		money.Amount(tokens.Output)*prices.Output
}
