// Package money holds amounts of US dollars: what a request costs, and the cap
// of a run.
package money

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Amount is an amount of US dollars in billionths of a dollar. What a token
// costs is a whole number of them, so no charge is ever rounded.
type Amount int64

const dollar Amount = 1_000_000_000

// maxSpendCap is the highest cap of a run.
const maxSpendCap = 1_000_000 * dollar

var spendCapPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})\.[0-9]{2}$`)

// ParseSpendCap reads a cap as the owner writes it in max_run_spend_usd: US
// dollars with exactly two decimals, more than zero.
func ParseSpendCap(text string) (Amount, error) {
	if !spendCapPattern.MatchString(text) {
		return 0, fmt.Errorf("max_run_spend_usd %q is not an amount in US dollars with two decimals, such as \"5.00\"", text)
	}
	// This cannot fail: the pattern leaves at most nine digits.
	cents, _ := strconv.ParseInt(strings.Replace(text, ".", "", 1), 10, 64)
	amount := Amount(cents) * (dollar / 100)
	if amount <= 0 || amount > maxSpendCap {
		return 0, fmt.Errorf("max_run_spend_usd %q must be more than 0.00 and at most %d.00", text, maxSpendCap/dollar)
	}
	return amount, nil
}

// String writes the amount in US dollars with nine decimals, the form of a
// ledger. No amount of MAGS is negative.
func (a Amount) String() string { return fmt.Sprintf("%d.%09d", a/dollar, a%dollar) }

func (a Amount) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

var amountPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.[0-9]{9}$`)

func (a *Amount) UnmarshalText(text []byte) error {
	if !amountPattern.Match(text) {
		return fmt.Errorf("%q is not an amount in US dollars with nine decimals", text)
	}
	// This cannot fail: the pattern leaves at most 18 digits.
	value, _ := strconv.ParseInt(strings.Replace(string(text), ".", "", 1), 10, 64)
	*a = Amount(value)
	return nil
}
