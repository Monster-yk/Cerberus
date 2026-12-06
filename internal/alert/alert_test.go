package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/store"
)

type settings store.NotificationSettings

func (s settings) GetNotificationSettings(context.Context, uuid.UUID) (store.NotificationSettings, error) {
	return store.NotificationSettings(s), nil
}

func event() Event {
	return Event{Repo: "acme/api", CommitSHA: "0123456789abcdef", PRNumber: 7, Title: "2 blocking findings", DetailsURL: "https://c.example/scans/1",
		Findings: []finding.Finding{
			{Severity: "low", Title: "minor", File: "a.go", StartLine: 1},
			{Severity: "critical", Title: "AWS key <script>", File: "config.go", StartLine: 12},
			{Severity: "high", Title: "token", File: "b.go", StartLine: 3},
		}}
}

func TestSlackAndEmail(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
	}))
	defer srv.Close()
	var mail []byte
	var rcpt []string
	a := &Alerter{
		Settings: settings{Enabled: true, MinSeverity: "high", SlackWebhook: srv.URL, EmailTo: []string{"sec@acme.test"}},
		SMTPAddr: "mailpit:1025", From: "cerberus@acme.test",
		Send: func(_ string, _ smtp.Auth, _ string, to []string, msg []byte) error { rcpt, mail = to, msg; return nil },
	}
	if err := a.Notify(context.Background(), event()); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	s := string(b)
	if !strings.Contains(s, "acme/api#7") || strings.Contains(s, "minor") || strings.Contains(s, "<script>") || !strings.Contains(s, "View scan") {
		t.Fatalf("slack payload: %s", s)
	}
	if strings.Index(s, "AWS key") > strings.Index(s, "token") {
		t.Fatal("not sorted by severity")
	}
	if rcpt[0] != "sec@acme.test" || !strings.Contains(string(mail), "Subject: Cerberus: 2 blocking findings") || strings.Contains(string(mail), "minor") {
		t.Fatalf("mail: %s", mail)
	}
}

func TestDisabledOrBelowThresholdSendsNothing(t *testing.T) {
	called := false
	send := func(string, smtp.Auth, string, []string, []byte) error { called = true; return nil }
	for _, s := range []settings{{Enabled: false, MinSeverity: "low", EmailTo: []string{"x@y.z"}}, {Enabled: true, MinSeverity: "critical", EmailTo: []string{"x@y.z"}}} {
		ev := event()
		if s.Enabled {
			ev.Findings = ev.Findings[:1]
		}
		_ = (&Alerter{Settings: s, SMTPAddr: "x:1", Send: send}).Notify(context.Background(), ev)
	}
	if called {
		t.Fatal("sent an alert that should have been filtered")
	}
}

func TestEmailHeaderInjection(t *testing.T) {
	ev := event()
	ev.Title = "x\r\nBcc: evil@example.com"
	msg := string(EmailMessage("a@b.c", []string{"d@e.f"}, ev))
	if strings.Contains(msg, "\r\nBcc:") {
		t.Fatal("header injection")
	}
}
