package admission

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"unicode/utf8"

	"execution-substrate/es/internal/staticarchive"
)

// The payload of a static-script is a small archive with one text file named
// entrypoint. ES checks that shape itself, whatever the owner's rules permit:
// the runtime that unpacks the payload in the job reads the same archive.
const (
	maxStaticScriptPayloadBytes    = 256 * 1024
	maxStaticScriptEntrypointBytes = 64 * 1024
	maxStaticScriptEntries         = 64
	maxStaticScriptDecodedBytes    = 16 * 1024 * 1024
	staticScriptEntrypointName     = "entrypoint"

	codePayloadInvalid    = "payload_invalid"
	payloadInvalidMessage = "the artifact's payload is not a static-script ES can run: publish a tar.gz of at most 256 KiB and 64 entries, with one text file named entrypoint of at most 64 KiB"
)

// readStaticScriptPayload returns the payload of a static-script artifact only
// after its bytes hash to the signed payload digest and have the shape above,
// so a :submit runs the very bytes that were checked.
func (s *Service) readStaticScriptPayload(ctx context.Context, payloadDigest string) ([]byte, *Error) {
	payload, cause, publicErr := s.fetchPayloadBytesWithin(ctx, payloadDigest, maxStaticScriptPayloadBytes)
	if boundedResponseTooLarge(cause) {
		return nil, payloadInvalidError()
	}
	if publicErr != nil {
		return nil, publicErr
	}
	if err := checkStaticScriptPayload(payload); err != nil {
		log.Printf("es admission: refused the payload %s: %v", payloadDigest, err)
		return nil, payloadInvalidError()
	}
	return payload, nil
}

func payloadInvalidError() *Error {
	return &Error{Status: http.StatusForbidden, Code: codePayloadInvalid, Message: payloadInvalidMessage}
}

func checkStaticScriptPayload(payload []byte) error {
	if len(payload) == 0 || len(payload) > maxStaticScriptPayloadBytes {
		return fmt.Errorf("it is %d bytes long", len(payload))
	}

	archive, err := staticarchive.Open(bytes.NewReader(payload), maxStaticScriptDecodedBytes)
	if err != nil {
		return fmt.Errorf("open the archive: %w", err)
	}
	defer archive.Close()

	var namespace staticarchive.Namespace
	entries := 0
	var foundEntrypoint bool
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read the archive: %w", err)
		}
		entries++
		if entries > maxStaticScriptEntries {
			return fmt.Errorf("the archive has more than %d entries", maxStaticScriptEntries)
		}

		name, err := namespace.Add(header)
		if err != nil {
			return err
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if name != staticScriptEntrypointName {
			if _, err := io.Copy(io.Discard, archive); err != nil {
				return fmt.Errorf("read an entry of the archive: %w", err)
			}
			continue
		}
		if foundEntrypoint {
			return fmt.Errorf("the archive has two entrypoints")
		}
		if header.Size < 0 || header.Size > maxStaticScriptEntrypointBytes {
			return fmt.Errorf("the entrypoint is %d bytes long", header.Size)
		}
		text, err := io.ReadAll(io.LimitReader(archive, maxStaticScriptEntrypointBytes+1))
		if err != nil {
			return fmt.Errorf("read the entrypoint: %w", err)
		}
		if len(text) > maxStaticScriptEntrypointBytes {
			return fmt.Errorf("the entrypoint is longer than its header says")
		}
		if !utf8.Valid(text) || bytes.IndexByte(text, 0) >= 0 {
			return fmt.Errorf("the entrypoint is not UTF-8 text")
		}
		foundEntrypoint = true
	}
	if err := archive.Finish(); err != nil {
		return fmt.Errorf("finish the archive: %w", err)
	}
	if !foundEntrypoint {
		return fmt.Errorf("the archive has no entrypoint")
	}
	return nil
}
