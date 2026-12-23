// Package modelapi holds what only MAGS knows about model APIs: their names,
// and what each model costs
// (.docs/system_overview/egress_lanes.md, section 9). ES never needs it.
package modelapi

import (
	"fmt"
	"time"

	"execution-substrate/mags/contract"
)

// AnthropicMessages is the model API of Anthropic's Messages format.
const AnthropicMessages = "anthropic-messages"

// Known are the model APIs that MAGS knows.
var Known = []string{AnthropicMessages}

// TokenPrices are the prices of one token of each kind.
type TokenPrices struct {
	Input        contract.Amount // input that no cache holds
	CacheWrite5m contract.Amount // input written to the vendor's cache for 5 minutes
	CacheWrite1h contract.Amount // input written to the vendor's cache for 1 hour
	CacheRead    contract.Amount // input read from the vendor's cache
	Output       contract.Amount
}

// PriceTier holds the prices of a request whose input, of every kind
// together, is above AbovePromptTokens tokens.
type PriceTier struct {
	AbovePromptTokens int64
	Prices            TokenPrices
}

// ModelPrice is one row of the price table.
type ModelPrice struct {
	API   string
	Model string
	// Tiers start at 0 tokens and rise.
	Tiers []PriceTier
	// ContextTokens is the most input a request can hold.
	ContextTokens int64
	// MaxOutputTokens is the most the model can write in one answer.
	MaxOutputTokens int64
	// ToolPromptTokens is what the vendor adds to a request that offers the
	// model tools of the client.
	ToolPromptTokens int64
	// ValidUntil is the first moment at which the row no longer counts.
	ValidUntil time.Time
}

// usdPerMillion is a price as the vendor writes it: thousandths of a US dollar
// for a million tokens.
func usdPerMillion(thousandths int64) contract.Amount { return contract.Amount(thousandths) }

// anthropicPrices were read on 2026-12-23 from
// https://platform.claude.com/docs/en/about-claude/pricing (prices, prices by
// prompt length, tool use tokens) and
// https://platform.claude.com/docs/en/about-claude/models/overview (context
// window, longest output). A model is here only when those pages give every
// value of its row. Read them again before moving the date.
var anthropicPricesValidUntil = time.Date(2027, time.April, 1, 0, 0, 0, 0, time.UTC)

var priceTable = []ModelPrice{
	{
		API: AnthropicMessages, Model: "claude-opus-5-6",
		Tiers: []PriceTier{{Prices: TokenPrices{
			Input: usdPerMillion(4_000), CacheWrite5m: usdPerMillion(5_000), CacheWrite1h: usdPerMillion(8_000),
			CacheRead: usdPerMillion(200), Output: usdPerMillion(20_000),
		}}},
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000, ToolPromptTokens: 285,
		ValidUntil: anthropicPricesValidUntil,
	},
	{
		API: AnthropicMessages, Model: "claude-opus-5-5",
		Tiers: []PriceTier{{Prices: TokenPrices{
			Input: usdPerMillion(4_000), CacheWrite5m: usdPerMillion(5_000), CacheWrite1h: usdPerMillion(8_000),
			CacheRead: usdPerMillion(200), Output: usdPerMillion(20_000),
		}}},
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000, ToolPromptTokens: 286,
		ValidUntil: anthropicPricesValidUntil,
	},
	{
		API: AnthropicMessages, Model: "claude-sonnet-5-6",
		Tiers: []PriceTier{{Prices: TokenPrices{
			Input: usdPerMillion(2_000), CacheWrite5m: usdPerMillion(2_500), CacheWrite1h: usdPerMillion(4_000),
			CacheRead: usdPerMillion(100), Output: usdPerMillion(10_000),
		}}},
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000, ToolPromptTokens: 285,
		ValidUntil: anthropicPricesValidUntil,
	},
	{
		API: AnthropicMessages, Model: "claude-sonnet-5-5",
		Tiers: []PriceTier{{Prices: TokenPrices{
			Input: usdPerMillion(2_000), CacheWrite5m: usdPerMillion(2_500), CacheWrite1h: usdPerMillion(4_000),
			CacheRead: usdPerMillion(100), Output: usdPerMillion(10_000),
		}}},
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000, ToolPromptTokens: 286,
		ValidUntil: anthropicPricesValidUntil,
	},
	{
		API: AnthropicMessages, Model: "claude-haiku-5-5",
		Tiers: []PriceTier{
			{Prices: TokenPrices{
				Input: usdPerMillion(100), CacheWrite5m: usdPerMillion(125), CacheWrite1h: usdPerMillion(200),
				CacheRead: usdPerMillion(10), Output: usdPerMillion(500),
			}},
			{AbovePromptTokens: 100_000, Prices: TokenPrices{
				Input: usdPerMillion(500), CacheWrite5m: usdPerMillion(625), CacheWrite1h: usdPerMillion(1_000),
				CacheRead: usdPerMillion(50), Output: usdPerMillion(2_500),
			}},
		},
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000, ToolPromptTokens: 286,
		ValidUntil: anthropicPricesValidUntil,
	},
}

// PriceOf returns the row of a model that is valid at now.
func PriceOf(api, model string, now time.Time) (ModelPrice, error) {
	for _, row := range priceTable {
		if row.API != api || row.Model != model {
			continue
		}
		if !now.Before(row.ValidUntil) {
			return ModelPrice{}, fmt.Errorf("the price of model %q was valid until %s: update the price table in mags/modelapi", model, row.ValidUntil.Format(time.DateOnly))
		}
		return row, nil
	}
	return ModelPrice{}, fmt.Errorf("model %q of model API %q is not in the price table: use a model that mags/modelapi lists", model, api)
}

// UnpublishedPromptTokens stands for what the vendor adds to a request without
// saying how much: Anthropic adds a system prompt while thinking is active and
// gives no size for it.
const UnpublishedPromptTokens = 4_096

// Reservation is the most that a request can cost. textBytes bounds the
// tokens of what the run sent, one for each byte; maxOutputTokens is the
// request's own limit, or 0 when it has none. Input counts at the price of a
// 5-minute cache write, the highest that a request on the closed list can
// ask for.
func (p ModelPrice) Reservation(textBytes int64, tools bool, maxOutputTokens int64) contract.Amount {
	input := textBytes + UnpublishedPromptTokens
	if tools {
		input += p.ToolPromptTokens
	}
	input = min(input, p.ContextTokens)
	output := maxOutputTokens
	if output == 0 {
		output = p.MaxOutputTokens
	}
	var most contract.Amount
	for _, tier := range p.Tiers {
		if input > tier.AbovePromptTokens {
			most = max(most, contract.Amount(input)*max(tier.Prices.Input, tier.Prices.CacheWrite5m)+contract.Amount(output)*tier.Prices.Output)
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
func (p ModelPrice) Charge(tokens TokenCounts) contract.Amount {
	prices := p.Tiers[0].Prices
	for _, tier := range p.Tiers {
		if tokens.Input+tokens.CacheWrite5m+tokens.CacheWrite1h+tokens.CacheRead > tier.AbovePromptTokens {
			prices = tier.Prices
		}
	}
	return contract.Amount(tokens.Input)*prices.Input +
		contract.Amount(tokens.CacheWrite5m)*prices.CacheWrite5m +
		contract.Amount(tokens.CacheWrite1h)*prices.CacheWrite1h +
		contract.Amount(tokens.CacheRead)*prices.CacheRead +
		contract.Amount(tokens.Output)*prices.Output
}
