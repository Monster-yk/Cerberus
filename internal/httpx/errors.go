package httpx

import "net/http"

// Problem represents a problem with a request.
type Problem struct {
	Type   string       `json:"type"`
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Detail string       `json:"detail,omitempty"`
	Errors []FieldError `json:"errors,omitempty"`
}

// WriteProblem writes a problem response in JSON format with the specified status code and details.
func WriteProblem(
	w http.ResponseWriter,
	_ *http.Request,
	status int,
	title string,
	detail string,
	errors []FieldError,
) {
	writeJSONWithType(w, status, "application/problem+json", Problem{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: detail,
		Errors: errors,
	})
}

// BadRequest writes a 400 Bad Request response with the provided detail and field errors.
func BadRequest(w http.ResponseWriter, r *http.Request, detail string, errors []FieldError) {
	WriteProblem(w, r, http.StatusBadRequest, "Bad Request", detail, errors)
}

// NotFound writes a 404 Not Found response.
func NotFound(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, http.StatusNotFound, "Not Found", "The requested resource was not found.", nil)
}

// Internal writes a 500 Internal Server Error response.
func Internal(w http.ResponseWriter, r *http.Request) {
	WriteProblem(
		w,
		r,
		http.StatusInternalServerError,
		"Internal Server Error",
		"An unexpected error occurred.",
		nil,
	)
}

// MethodNotAllowed writes a 405 Method Not Allowed response.
func MethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, http.StatusMethodNotAllowed, "Method Not Allowed",
		"The method is not supported for this resource.", nil)
}

// Conflict writes a 409 Conflict response.
func Conflict(w http.ResponseWriter, r *http.Request, detail string) {
	WriteProblem(w, r, http.StatusConflict, "Conflict", detail, nil)
}

// Unauthorized writes a 401 response.
func Unauthorized(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, http.StatusUnauthorized, "Unauthorized", "Authentication is required.", nil)
}

// Forbidden writes a 403 response.
func Forbidden(w http.ResponseWriter, r *http.Request, detail string) {
	WriteProblem(w, r, http.StatusForbidden, "Forbidden", detail, nil)
}
