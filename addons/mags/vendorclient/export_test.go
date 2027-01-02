package vendorclient

import (
	"context"
	"io"
	"time"
)

// Limits returns the limits of a client.
func Limits(c *Client) (connect, handshake, silence, firstAnswer time.Duration, headerBytes int64) {
	return c.connect, c.transport.TLSHandshakeTimeout, c.silence, c.transport.ResponseHeaderTimeout, c.transport.MaxResponseHeaderBytes
}

// SetLimits makes the limits of a client short enough for a test.
func SetLimits(c *Client, connect, silence time.Duration) {
	c.connect, c.transport.TLSHandshakeTimeout, c.silence = connect, connect, silence
}

// SetFirstAnswerLimit does the same for the wait for the vendor's answer.
func SetFirstAnswerLimit(c *Client, limit time.Duration) { c.transport.ResponseHeaderTimeout = limit }

// SetDial sends the connections of a client elsewhere.
func SetDial(c *Client, dial Dial) { c.transport.DialContext = dial }

// AnswerBody returns body as the body of an answer to a request with ctx.
func AnswerBody(ctx context.Context, body io.ReadCloser) io.ReadCloser {
	return &answerBody{
		ReadCloser: body, ctx: ctx, cancel: func(error) {}, limit: time.Hour,
		silence: time.NewTimer(time.Hour),
	}
}
