// Package timeoutlimit is the one rule for the timeouts in the services'
// configurations.
package timeoutlimit

import "fmt"

// MaxSeconds is the longest timeout: one hour. The services turn a timeout
// into a time.Duration. A larger number can wrap around to a negative
// duration, or to 0, and a timeout of 0 is no limit at all.
const MaxSeconds = 3600

// Check refuses a timeout that is not between 1 and MaxSeconds. field is its
// name in the configuration.
func Check(field string, seconds int) error {
	if seconds <= 0 {
		return fmt.Errorf("%s must be greater than 0", field)
	}
	if seconds > MaxSeconds {
		return fmt.Errorf("%s is %d, above the limit of %d: lower it", field, seconds, MaxSeconds)
	}
	return nil
}
