package anthropicmessages

import (
	"time"

	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
)

// unpublishedPromptTokens stands for what the vendor adds to a request without
// saying how much: it adds a system prompt while thinking is active and gives
// no size for it.
const unpublishedPromptTokens = 4_096

// usdPerMillion is a price as the vendor writes it: thousandths of a US dollar
// for a million tokens.
func usdPerMillion(thousandths int64) money.Amount { return money.Amount(thousandths) }

// The prices were read on 2026-12-23, and again on 2026-12-31, from
// https://platform.claude.com/docs/en/about-claude/pricing (prices, prices by
// prompt length, tool use tokens) and
// https://platform.claude.com/docs/en/about-claude/models/overview (context
// window, longest output). A model is here only when those pages give every
// value of its row. Read them again before moving the date.
var pricesValidUntil = time.Date(2027, time.April, 1, 0, 0, 0, 0, time.UTC)

// row is a row of the price table with what all of them share.
func row(model string, toolPromptTokens int64, tiers ...modelapi.PriceTier) modelapi.ModelPrice {
	return modelapi.ModelPrice{
		Model: model, Tiers: tiers,
		ContextTokens: 1_000_000, MaxOutputTokens: 128_000,
		AddedTokens: unpublishedPromptTokens, ToolPromptTokens: toolPromptTokens,
		ValidUntil: pricesValidUntil,
	}
}

var (
	opusPrices = modelapi.PriceTier{Prices: modelapi.TokenPrices{
		Input: usdPerMillion(4_000), CacheWrite5m: usdPerMillion(5_000), CacheWrite1h: usdPerMillion(8_000),
		CacheRead: usdPerMillion(200), Output: usdPerMillion(20_000),
	}}
	sonnetPrices = modelapi.PriceTier{Prices: modelapi.TokenPrices{
		Input: usdPerMillion(2_000), CacheWrite5m: usdPerMillion(2_500), CacheWrite1h: usdPerMillion(4_000),
		CacheRead: usdPerMillion(100), Output: usdPerMillion(10_000),
	}}
)

var priceTable = []modelapi.ModelPrice{
	row("claude-opus-5-6", 285, opusPrices),
	row("claude-opus-5-5", 286, opusPrices),
	row("claude-sonnet-5-6", 285, sonnetPrices),
	row("claude-sonnet-5-5", 286, sonnetPrices),
	row("claude-haiku-5-5", 286,
		modelapi.PriceTier{Prices: modelapi.TokenPrices{
			Input: usdPerMillion(100), CacheWrite5m: usdPerMillion(125), CacheWrite1h: usdPerMillion(200),
			CacheRead: usdPerMillion(10), Output: usdPerMillion(500),
		}},
		modelapi.PriceTier{AbovePromptTokens: 100_000, Prices: modelapi.TokenPrices{
			Input: usdPerMillion(500), CacheWrite5m: usdPerMillion(625), CacheWrite1h: usdPerMillion(1_000),
			CacheRead: usdPerMillion(50), Output: usdPerMillion(2_500),
		}},
	),
}

// mostContextTokens is the longest input that any row has.
func mostContextTokens() int64 {
	most := int64(0)
	for _, row := range priceTable {
		most = max(most, row.ContextTokens)
	}
	return most
}

// PriceOf implements modelapi.API.
func (API) PriceOf(model string, now time.Time) (modelapi.ModelPrice, error) {
	return modelapi.PriceOf(priceTable, model, now)
}
