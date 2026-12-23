package contract

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Amount is an amount of US dollars in billionths of a dollar. Every price of
// the price table is a whole number of them for each token, so no charge is
// ever rounded.
type Amount int64

const dollar Amount = 1_000_000_000

// MaxRunSpend is the highest cap an allowance may carry.
const MaxRunSpend = 1_000_000 * dollar

var spendCapPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})\.[0-9]{2}$`)

// ParseSpendCap reads a cap as the owner writes it in max_run_spend_usd: US
// dollars with exactly two decimals, more than zero.
func ParseSpendCap(text string) (Amount, error) {
	if !spendCapPattern.MatchString(text) {
		return 0, fmt.Errorf("max_run_spend_usd %q is not an amount in US dollars with two decimals, such as \"5.00\"", text)
	}
	cents, err := strconv.ParseInt(strings.Replace(text, ".", "", 1), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("max_run_spend_usd %q: %w", text, err)
	}
	amount := Amount(cents) * (dollar / 100)
	if amount <= 0 || amount > MaxRunSpend {
		return 0, fmt.Errorf("max_run_spend_usd %q must be more than 0.00 and at most %d.00", text, MaxRunSpend/dollar)
	}
	return amount, nil
}

// String writes the amount in US dollars with nine decimals, the form of a
// ledger.
func (a Amount) String() string {
	sign := ""
	if a < 0 {
		sign, a = "-", -a
	}
	return fmt.Sprintf("%s%d.%09d", sign, a/dollar, a%dollar)
}

func (a Amount) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

var amountPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.[0-9]{9}$`)

func (a *Amount) UnmarshalText(text []byte) error {
	if !amountPattern.Match(text) {
		return fmt.Errorf("%q is not an amount in US dollars with nine decimals", text)
	}
	value, err := strconv.ParseInt(strings.Replace(string(text), ".", "", 1), 10, 64)
	if err != nil {
		return err
	}
	*a = Amount(value)
	return nil
}
