package vendorclient

import "time"

// Limits returns the limits of a client.
func Limits(c *Client) (connect, silence, firstAnswer time.Duration, headerBytes int64) {
	return c.connect, c.silence, c.transport.ResponseHeaderTimeout, c.transport.MaxResponseHeaderBytes
}

// SetLimits makes the limits of a client short enough for a test.
func SetLimits(c *Client, connect, silence time.Duration) { c.connect, c.silence = connect, silence }

// SetDial sends the connections of a client elsewhere.
func SetDial(c *Client, dial Dial) { c.transport.DialContext = dial }
