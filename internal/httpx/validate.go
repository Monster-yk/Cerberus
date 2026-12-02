package httpx

import (
	"net/http"
	"strings"
)

// FieldError represents a validation error for a specific field in a request.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// CreateRepoRequest represents the expected structure of a request to create a repository.
type CreateRepoRequest struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Validate checks the CreateRepoRequest for required fields and returns a slice of FieldError if any validations fail.
func (r CreateRepoRequest) Validate() []FieldError {
	var errors []FieldError

	if strings.TrimSpace(r.Name) == "" {
		errors = append(errors, FieldError{
			Field:   "name",
			Message: "required",
		})
	}

	if strings.TrimSpace(r.URL) == "" {
		errors = append(errors, FieldError{
			Field:   "url",
			Message: "required",
		})

	}
	return errors
}

// DecodeJSONWithValidation decodes a JSON request body into the provided destination struct and validates it.
func DecodeJSONWithValidation(
	w http.ResponseWriter,
	r *http.Request,
	dst interface{},
) []FieldError {
	if err := DecodeJSON(w, r, dst); err != nil {
		return []FieldError{{
			Field:   "body",
			Message: err.Error(),
		}}
	}

	validator, ok := dst.(interface{ Validate() []FieldError })
	if !ok {
		return nil
	}
	return validator.Validate()
}
