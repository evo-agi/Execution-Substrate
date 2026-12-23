package money

import "testing"

func TestASpendCapHasOneSpelling(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]Amount{
		"0.01":       10_000_000,
		"5.00":       5_000_000_000,
		"1000000.00": 1_000_000_000_000_000,
	} {
		if got, err := ParseSpendCap(text); err != nil || got != want {
			t.Errorf("ParseSpendCap(%q) = %d, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "5", "5.0", "5.000", "05.00", "+5.00", "-5.00", " 5.00", "5.00 ", "5,00", "0.00", "1000000.01", "99999999999999999999.00", "NaN", "1e2", ".50", "５.00"} {
		if got, err := ParseSpendCap(text); err == nil {
			t.Errorf("ParseSpendCap(%q) = %d", text, got)
		}
	}
}

func TestAnAmountHasOneSpelling(t *testing.T) {
	t.Parallel()

	for _, amount := range []Amount{0, 1, 999_999_999, 1_000_000_000, 1_234_567_890, 999_999_999_999_999_999} {
		text, err := amount.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var again Amount
		if err := again.UnmarshalText(text); err != nil || again != amount {
			t.Errorf("%d is written as %s and read as %d, %v", amount, text, again, err)
		}
	}
	if got := Amount(1_234_567_890).String(); got != "1.234567890" {
		t.Errorf("String = %s", got)
	}
	for _, text := range []string{"", "1", "1.0", "-1.000000000", "+1.000000000", "01.000000000", "1.0000000000", "1000000000.000000000", "1,000000000"} {
		var amount Amount
		if err := amount.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%q is read as %d", text, amount)
		}
	}
}
