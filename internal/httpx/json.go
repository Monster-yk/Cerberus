// Package httpx provides shared HTTP helpers.
package httpx

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

const maxRequestBodyBytes = 1 << 20

// WriteJSON writes a JSON response with the supplied status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	writeJSONWithType(w, status, "application/json", v)
}

// writeJSONWithType writes a JSON response with the supplied status code and content type.
func writeJSONWithType(w http.ResponseWriter, status int, contentType string, v any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("write json", "err", err)
	}
}

// DecodeJSON decodes and validates a JSON request body.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	return decoder.Decode(dst)
}
