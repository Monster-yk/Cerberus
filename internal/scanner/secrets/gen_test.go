package secrets

import (
	"math/rand/v2"
	"strings"
)

// Fake secrets are generated at test time from a fixed seed, so no
// secret-shaped literal is committed (and push protection stays quiet).

const (
	upperNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	alnum    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b64      = alnum + "/+"
	urlsafe  = alnum + "_-"
)

type gen struct{ r *rand.Rand }

func newGen(seed uint64) *gen { return &gen{rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} } //nolint:gosec // test data

func (g *gen) str(charset string, n int) string {
	var b strings.Builder
	for range n {
		b.WriteByte(charset[g.r.IntN(len(charset))])
	}
	return b.String()
}

// fake returns a random, well-formed fake value for a rule.
func (g *gen) fake(rule string) string {
	switch rule {
	case "aws-access-key-id":
		return "AK" + "IA" + g.str(upperNum, 16)
	case "aws-secret-access-key":
		return g.str(b64, 40)
	case "github-pat":
		return "gh" + "p_" + g.str(alnum, 36)
	case "github-fine-grained-pat":
		return "github" + "_pat_" + g.str(alnum+"_", 82)
	case "github-app-token":
		return "gh" + "s_" + g.str(alnum, 36)
	case "gitlab-pat":
		return "gl" + "pat-" + g.str(urlsafe, 20)
	case "slack-token":
		return "xo" + "xb-" + g.str("0123456789", 12) + "-" + g.str(alnum, 24)
	case "slack-webhook":
		return "https://hooks.slack" + ".com/services/T" + g.str(upperNum, 8) + "/B" + g.str(upperNum, 8) + "/" + g.str(alnum, 24)
	case "stripe-live-key":
		return "sk" + "_live_" + g.str(alnum, 32)
	case "google-api-key":
		return "AI" + "za" + g.str(urlsafe, 35)
	case "npm-token":
		return "np" + "m_" + g.str(alnum, 36)
	case "sendgrid-api-key":
		return "S" + "G." + g.str(urlsafe, 22) + "." + g.str(urlsafe, 43)
	case "jwt":
		return "ey" + "J" + g.str(urlsafe, 30) + ".ey" + "J" + g.str(urlsafe, 40) + "." + g.str(urlsafe, 43)
	case "database-url-password", "generic-password-assignment":
		return g.str(alnum, 6) + "#" + g.str(alnum, 10)
	}
	panic("no generator for " + rule)
}

// line embeds a fake value in a realistic line for its rule.
func (g *gen) line(rule string) string {
	if rule == "private-key" {
		return "-----BEGIN RSA " + "PRIVATE KEY-----"
	}
	v := g.fake(rule)
	switch rule {
	case "aws-secret-access-key":
		return `aws_secret_access_key = "` + v + `"`
	case "database-url-password":
		return `DATABASE_URL=postgres://app:` + v + `@db.internal:5432/app`
	case "generic-password-assignment":
		return `db_password = "` + v + `"`
	}
	forms := []string{`TOKEN = "%s"`, `export KEY=%s`, `  "key": "%s",`, `client.auth('%s')`, `%s`}
	return strings.Replace(forms[g.r.IntN(len(forms))], "%s", v, 1)
}
