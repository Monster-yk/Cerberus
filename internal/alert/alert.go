// Package alert sends Slack and email notifications when a scan fails policy.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/smtp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/store"
)

// Event is one failed scan.
type Event struct {
	OrgID      uuid.UUID
	Repo       string
	CommitSHA  string
	PRNumber   int
	Title      string // e.g. "3 blocking findings"
	Findings   []finding.Finding
	DetailsURL string // dashboard link to the scan
}

// Settings loads an org's notification settings.
type Settings interface {
	GetNotificationSettings(ctx context.Context, orgID uuid.UUID) (store.NotificationSettings, error)
}

// SendMail matches net/smtp.SendMail so tests can capture messages.
type SendMail func(addr string, a smtp.Auth, from string, to []string, msg []byte) error

// Alerter delivers events according to org settings.
type Alerter struct {
	Settings Settings
	HTTP     *http.Client
	SMTPAddr string // empty disables email
	From     string
	Send     SendMail // default smtp.SendMail
	Logger   *slog.Logger
}

// Notify sends the event to every configured channel. Delivery problems are
// logged and returned joined; they never fail the scan.
func (a *Alerter) Notify(ctx context.Context, ev Event) error {
	s, err := a.Settings.GetNotificationSettings(ctx, ev.OrgID)
	if err != nil || !s.Enabled {
		return err
	}
	var fs []finding.Finding
	for _, f := range ev.Findings {
		if finding.AtLeast(f.Severity, s.MinSeverity) {
			fs = append(fs, f)
		}
	}
	if len(fs) == 0 {
		return nil
	}
	sort.SliceStable(fs, func(i, j int) bool { return finding.Rank(fs[i].Severity) > finding.Rank(fs[j].Severity) })
	ev.Findings = fs
	var errs []string
	if s.SlackWebhook != "" {
		if err := a.slack(ctx, s.SlackWebhook, ev); err != nil {
			errs = append(errs, "slack: "+err.Error())
		}
	}
	if a.SMTPAddr != "" && len(s.EmailTo) > 0 {
		if err := a.email(s.EmailTo, ev); err != nil {
			errs = append(errs, "email: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("alert delivery: %s", strings.Join(errs, "; "))
	}
	return nil
}

const maxListed = 5

var emoji = map[string]string{"critical": ":red_circle:", "high": ":large_orange_circle:", "medium": ":large_yellow_circle:", "low": ":white_circle:", "info": ":white_circle:"}

// SlackMessage builds the Block Kit payload. Finding text is attacker
// controlled, so it goes in plain_text or escaped mrkdwn, never raw.
func SlackMessage(ev Event) map[string]any {
	where := ev.Repo + "@" + short(ev.CommitSHA)
	if ev.PRNumber > 0 {
		where = fmt.Sprintf("%s#%d", ev.Repo, ev.PRNumber)
	}
	var lines []string
	for i, f := range ev.Findings {
		if i == maxListed {
			lines = append(lines, fmt.Sprintf("…and %d more", len(ev.Findings)-maxListed))
			break
		}
		lines = append(lines, fmt.Sprintf("%s *%s* %s — `%s:%d`", emoji[f.Severity], esc(strings.ToUpper(f.Severity)), esc(f.Title), esc(f.File), f.StartLine))
	}
	blocks := []any{
		map[string]any{"type": "header", "text": map[string]any{"type": "plain_text", "text": "Cerberus: " + ev.Title}},
		map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": "*" + esc(where) + "*\n" + strings.Join(lines, "\n")}},
	}
	if ev.DetailsURL != "" {
		blocks = append(blocks, map[string]any{"type": "actions", "elements": []any{map[string]any{
			"type": "button", "text": map[string]any{"type": "plain_text", "text": "View scan"}, "url": ev.DetailsURL, "style": "danger",
		}}})
	}
	return map[string]any{"text": "Cerberus: " + ev.Title + " in " + where, "blocks": blocks}
}

func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'", "*", "∗").Replace(s)
}

func short(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func (a *Alerter) slack(ctx context.Context, url string, ev Event) error {
	body, _ := json.Marshal(SlackMessage(ev))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c := a.HTTP
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// EmailMessage renders a plain-text email (no HTML, so no injection surface).
func EmailMessage(from string, to []string, ev Event) []byte {
	var b strings.Builder
	subject := "Cerberus: " + ev.Title + " in " + ev.Repo
	clean := func(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		clean(from), clean(strings.Join(to, ", ")), mime.QEncoding.Encode("utf-8", clean(subject)))
	fmt.Fprintf(&b, "%s at %s", ev.Repo, short(ev.CommitSHA))
	if ev.PRNumber > 0 {
		fmt.Fprintf(&b, " (PR #%d)", ev.PRNumber)
	}
	b.WriteString(" failed policy.\r\n\r\n")
	for _, f := range ev.Findings {
		fmt.Fprintf(&b, "[%s] %s\r\n    %s:%d\r\n", strings.ToUpper(f.Severity), clean(f.Title), clean(f.File), f.StartLine)
	}
	if ev.DetailsURL != "" {
		fmt.Fprintf(&b, "\r\nDetails: %s\r\n", ev.DetailsURL)
	}
	return []byte(b.String())
}

func (a *Alerter) email(to []string, ev Event) error {
	send := a.Send
	if send == nil {
		send = smtp.SendMail
	}
	return send(a.SMTPAddr, nil, a.From, to, EmailMessage(a.From, to, ev))
}
