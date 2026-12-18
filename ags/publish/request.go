package publish

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"execution-substrate/internal/httpx"
)

var (
	errMetadataTooLarge = errors.New("publish request metadata too large")
	errRepeatedPart     = errors.New("publish request names a part twice")
)

// sentRequest is a publish request as the publisher sent it: its payload,
// and its other three parts as the JSON text they were sent as, which
// DecodeRequest measures before it decodes them. Its field names are those
// of PublishRequest.
type sentRequest struct {
	ArtifactPayloadB64 sentPayload `json:"artifact_payload_b64"`
	Artifact           sentPart    `json:"artifact"`
	Publication        sentPart    `json:"publication"`
	Admission          sentPart    `json:"admission"`
}

// sentPayload is the artifact_payload_b64 of a publish request.
type sentPayload struct {
	value string
	sent  bool
}

func (p *sentPayload) UnmarshalJSON(data []byte) error {
	if p.sent {
		return errRepeatedPart
	}
	p.sent = true
	return json.Unmarshal(data, &p.value)
}

// sentPart is the artifact, publication or admission of a publish request,
// as sent. It keeps no part longer than MaxMetadataBytes.
type sentPart struct {
	text json.RawMessage
	sent bool
}

func (p *sentPart) UnmarshalJSON(data []byte) error {
	if p.sent {
		return errRepeatedPart
	}
	p.sent = true
	if int64(len(data)) > MaxMetadataBytes {
		return errMetadataTooLarge
	}
	p.text = append(json.RawMessage(nil), data...)
	return nil
}

// decode decodes the part into target as the request's strict decoding
// does: it refuses unknown fields, and a part that was not sent leaves
// target as it is.
func (p sentPart) decode(target any) error {
	if len(p.text) == 0 {
		return nil
	}
	return httpx.DecodeStrictJSON(bytes.NewReader(p.text), target)
}

// DecodeRequest decodes a publish request from body, a request body bounded
// to MaxRequestBytes (httpx.LimitBody). Its decoding is strict: it refuses
// unknown fields, anything after the request's one JSON document, and a
// request that names one of its four parts twice. It refuses a request
// whose artifact, publication and admission are together longer than
// MaxMetadataBytes before it decodes any of them, so the lists in them (policy
// decisions, environment variables, capabilities, mount targets) are never
// built from more than that many bytes. Its error is RequestTooLarge for a
// body that passes its bound, metadataTooLarge for longer metadata, and
// 400 invalid_request for any other request it cannot decode.
func DecodeRequest(body io.Reader) (PublishRequest, *Error) {
	var sent sentRequest
	if err := httpx.DecodeStrictJSON(body, &sent); err != nil {
		switch {
		case httpx.BodyTooLarge(err):
			return PublishRequest{}, RequestTooLarge()
		case errors.Is(err, errMetadataTooLarge):
			return PublishRequest{}, metadataTooLarge()
		default:
			return PublishRequest{}, invalidRequestBody()
		}
	}
	if int64(len(sent.Artifact.text)+len(sent.Publication.text)+len(sent.Admission.text)) > MaxMetadataBytes {
		return PublishRequest{}, metadataTooLarge()
	}

	request := PublishRequest{ArtifactPayloadB64: sent.ArtifactPayloadB64.value}
	if sent.Artifact.decode(&request.Artifact) != nil ||
		sent.Publication.decode(&request.Publication) != nil ||
		sent.Admission.decode(&request.Admission) != nil {
		return PublishRequest{}, invalidRequestBody()
	}
	return request, nil
}

// invalidRequestBody is the publish error for a request AGS cannot decode.
func invalidRequestBody() *Error {
	return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invalid request body"}
}
