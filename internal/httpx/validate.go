package httpx

import "net/http"

// FieldError represents a validation error for a specific field in a request.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Validator is implemented by request types that can validate themselves.
type Validator interface {
	Validate() []FieldError
}

// DecodeJSONWithValidation decodes the body into dst and, if dst implements Validator, validates it.
func DecodeJSONWithValidation(w http.ResponseWriter, r *http.Request, dst any) []FieldError {
	if err := DecodeJSON(w, r, dst); err != nil {
		return []FieldError{{Field: "body", Message: "invalid JSON body"}}
	}

	if v, ok := dst.(Validator); ok {
		return v.Validate()
	}
	return nil
}
