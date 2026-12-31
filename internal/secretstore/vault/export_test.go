package vault

import "net/http"

// Transport returns the transport that carries the store's requests.
func (s *Store) Transport() *http.Transport {
	return s.client.Transport.(interface{ Unwrap() http.RoundTripper }).Unwrap().(*http.Transport)
}
