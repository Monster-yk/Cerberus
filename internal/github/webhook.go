// Package github talks to GitHub as a GitHub App: verifying webhooks,
// authenticating with JWTs and installation tokens, and calling the REST API.
package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
)

// MaxWebhookBytes is GitHub's documented 25 MB payload cap.
const MaxWebhookBytes = 25 << 20

// Webhook verification errors.
var (
	ErrMissingSignature = errors.New("missing X-Hub-Signature-256")
	ErrBadSignature     = errors.New("signature mismatch")
)

// Sign returns the X-Hub-Signature-256 value GitHub would send for body.
func Sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature checks header against an HMAC-SHA256 of body. The comparison
// is constant-time (hmac.Equal) so attackers can't learn the signature byte by
// byte from response timings.
func VerifySignature(secret, body []byte, header string) error {
	if header == "" {
		return ErrMissingSignature
	}
	if !strings.HasPrefix(header, "sha256=") {
		return ErrBadSignature
	}
	if !hmac.Equal([]byte(Sign(secret, body)), []byte(header)) {
		return ErrBadSignature
	}
	return nil
}

// Delivery is a verified webhook request.
type Delivery struct {
	ID    string // X-GitHub-Delivery (unique per delivery, reused on redelivery)
	Event string // X-GitHub-Event
	Body  []byte
}

// ReadDelivery reads (with a size cap) and verifies a webhook request.
func ReadDelivery(r *http.Request, secret []byte) (Delivery, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxWebhookBytes+1))
	if err != nil {
		return Delivery{}, err
	}
	if len(body) > MaxWebhookBytes {
		return Delivery{}, errors.New("payload too large")
	}
	if err := VerifySignature(secret, body, r.Header.Get("X-Hub-Signature-256")); err != nil {
		return Delivery{}, err
	}
	d := Delivery{
		ID:    r.Header.Get("X-GitHub-Delivery"),
		Event: r.Header.Get("X-GitHub-Event"),
		Body:  body,
	}
	if d.ID == "" || d.Event == "" {
		return Delivery{}, errors.New("missing delivery headers")
	}
	return d, nil
}
