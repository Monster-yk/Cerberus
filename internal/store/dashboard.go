package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/risk"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

// ---- Users, memberships, sessions ----

// GitHubUser is the profile returned by GitHub at login.
type GitHubUser struct {
	ID        int64
	Login     string
	Name      string
	Email     string
	AvatarURL string
}

// UpsertGitHubUser creates or refreshes a user from their GitHub profile.
func (s *Store) UpsertGitHubUser(ctx context.Context, u GitHubUser) (db.User, error) {
	email := u.Email
	if email == "" {
		email = fmt.Sprintf("%d+%s@users.noreply.github.com", u.ID, u.Login)
	}
	id := u.ID
	row, err := s.q.UpsertGitHubUser(ctx, db.UpsertGitHubUserParams{Email: email, Name: u.Name, GithubID: &id, Login: u.Login, AvatarUrl: u.AvatarURL})
	return row, mapErr(err)
}

// GetUser loads a user.
func (s *Store) GetUser(ctx context.Context, id uuid.UUID) (db.User, error) {
	u, err := s.q.GetUser(ctx, id)
	return u, mapErr(err)
}

// Membership is one org a user belongs to.
type Membership = db.ListMembershipsRow

// Memberships lists a user's orgs.
func (s *Store) Memberships(ctx context.Context, userID uuid.UUID) ([]Membership, error) {
	rows, err := s.q.ListMemberships(ctx, userID)
	return rows, mapErr(err)
}

// Role returns a user's role in an org, or apperr.ErrNotFound.
func (s *Store) Role(ctx context.Context, orgID, userID uuid.UUID) (string, error) {
	r, err := s.q.GetMembership(ctx, db.GetMembershipParams{OrgID: orgID, UserID: userID})
	return r, mapErr(err)
}

// EnsureMembership adds a user to an org if they are not a member yet.
func (s *Store) EnsureMembership(ctx context.Context, orgID, userID uuid.UUID, role string) error {
	return mapErr(s.q.EnsureMembership(ctx, db.EnsureMembershipParams{OrgID: orgID, UserID: userID, Role: role}))
}

// OrgForInstallation maps a GitHub App installation to its org.
func (s *Store) OrgForInstallation(ctx context.Context, installationID int64) (uuid.UUID, error) {
	id, err := s.q.OrgForInstallation(ctx, installationID)
	return id, mapErr(err)
}

// HashToken is SHA-256, used for session IDs and API keys.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Session is a stored login session.
type Session = db.Session

// CreateSession stores a session under the hash of its ID.
func (s *Store) CreateSession(ctx context.Context, id string, userID uuid.UUID, orgID *uuid.UUID, expires time.Time, ip, ua string) error {
	return mapErr(s.q.CreateSession(ctx, db.CreateSessionParams{
		IDHash: HashToken(id), UserID: userID, OrgID: orgID, ExpiresAt: expires, Ip: ip, UserAgent: truncate(ua, 300),
	}))
}

// GetSession looks a session up by its raw ID.
func (s *Store) GetSession(ctx context.Context, id string) (Session, error) {
	sess, err := s.q.GetSession(ctx, HashToken(id))
	return sess, mapErr(err)
}

// TouchSession records activity (for the idle timeout).
func (s *Store) TouchSession(ctx context.Context, id string) error {
	return mapErr(s.q.TouchSession(ctx, HashToken(id)))
}

// SetSessionOrg switches the active org.
func (s *Store) SetSessionOrg(ctx context.Context, id string, orgID uuid.UUID) error {
	return mapErr(s.q.SetSessionOrg(ctx, db.SetSessionOrgParams{IDHash: HashToken(id), OrgID: &orgID}))
}

// DeleteSession logs a session out.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	return mapErr(s.q.DeleteSession(ctx, HashToken(id)))
}

// PruneSessions deletes expired and idle sessions.
func (s *Store) PruneSessions(ctx context.Context, idleBefore time.Time) (int64, error) {
	n, err := s.q.PruneSessions(ctx, idleBefore)
	return n, mapErr(err)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- Triage ----

// TriageStatuses are the allowed finding statuses.
var TriageStatuses = map[string]bool{"open": true, "acknowledged": true, "false_positive": true, "wont_fix": true, "fixed": true}

// TriageChange is one status change request.
type TriageChange struct {
	OrgID     uuid.UUID
	FindingID uuid.UUID
	ActorID   *uuid.UUID
	Status    string
	Comment   string
}

// SetFindingStatus changes the triage status of a finding's fingerprint in
// its repository and records the event, atomically. Returns the old status.
func (s *Store) SetFindingStatus(ctx context.Context, c TriageChange) (string, error) {
	if !TriageStatuses[c.Status] {
		return "", apperr.Invalid("status", "must be one of open, acknowledged, false_positive, wont_fix, fixed")
	}
	var from string
	err := s.InTx(ctx, func(q *db.Queries) error {
		ref, err := q.GetFindingRef(ctx, db.GetFindingRefParams{ID: c.FindingID, OrgID: c.OrgID})
		if err != nil {
			return err
		}
		from = ref.Status
		if err := q.UpsertTriage(ctx, db.UpsertTriageParams{
			RepositoryID: ref.RepositoryID, Fingerprint: ref.Fingerprint, OrgID: c.OrgID, Status: c.Status,
			FirstSeenAt: ref.CreatedAt, UpdatedBy: c.ActorID,
		}); err != nil {
			return err
		}
		if err := q.SetFindingsStatus(ctx, db.SetFindingsStatusParams{RepositoryID: ref.RepositoryID, Fingerprint: ref.Fingerprint, Status: c.Status}); err != nil {
			return err
		}
		if from == c.Status && c.Comment == "" {
			return nil
		}
		return q.InsertFindingEvent(ctx, db.InsertFindingEventParams{
			OrgID: c.OrgID, RepositoryID: ref.RepositoryID, Fingerprint: ref.Fingerprint, ActorID: c.ActorID,
			FromStatus: from, ToStatus: c.Status, Comment: c.Comment,
		})
	})
	return from, mapErr(err)
}

// BulkSetFindingStatus changes many findings in one transaction with set-
// based statements (ANY($1)) and returns how many fingerprints changed.
func (s *Store) BulkSetFindingStatus(ctx context.Context, orgID uuid.UUID, ids []uuid.UUID, actor *uuid.UUID, status, comment string) (int, error) {
	if !TriageStatuses[status] {
		return 0, apperr.Invalid("status", "must be one of open, acknowledged, false_positive, wont_fix, fixed")
	}
	if len(ids) == 0 || len(ids) > 1000 {
		return 0, apperr.Invalid("ids", "must contain 1 to 1000 finding IDs")
	}
	var n int
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Events first, from the current state, for rows whose status changes.
		if _, err := tx.Exec(ctx, `
			INSERT INTO finding_events (org_id, repository_id, fingerprint, actor_id, from_status, to_status, comment)
			SELECT DISTINCT ON (repository_id, fingerprint) org_id, repository_id, fingerprint, $3, status, $4, $5
			FROM findings WHERE org_id = $1 AND id = ANY($2) AND status <> $4`, orgID, ids, actor, status, comment); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO finding_triage (repository_id, fingerprint, org_id, status, first_seen_at, updated_by, fixed_at)
			SELECT DISTINCT ON (repository_id, fingerprint) repository_id, fingerprint, org_id, $4, created_at, $3,
			       CASE WHEN $4 = 'fixed' THEN now() END
			FROM findings WHERE org_id = $1 AND id = ANY($2)
			ON CONFLICT (repository_id, fingerprint) DO UPDATE SET status = EXCLUDED.status, updated_at = now(),
			    updated_by = EXCLUDED.updated_by,
			    fixed_at = CASE WHEN EXCLUDED.status = 'fixed' THEN coalesce(finding_triage.fixed_at, now()) ELSE NULL END`,
			orgID, ids, actor, status); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE findings f SET status = $3, updated_at = now()
			FROM (SELECT DISTINCT repository_id, fingerprint FROM findings WHERE org_id = $1 AND id = ANY($2)) k
			WHERE f.repository_id = k.repository_id AND f.fingerprint = k.fingerprint AND f.status <> $3`,
			orgID, ids, status)
		n = int(tag.RowsAffected())
		return err
	})
	return n, mapErr(err)
}

// FindingEvent is one entry of a finding's timeline.
type FindingEvent = db.ListFindingEventsRow

// FindingEvents returns the triage timeline of a finding.
func (s *Store) FindingEvents(ctx context.Context, orgID, findingID uuid.UUID) ([]FindingEvent, error) {
	ref, err := s.q.GetFindingRef(ctx, db.GetFindingRefParams{ID: findingID, OrgID: orgID})
	if err != nil {
		return nil, mapErr(err)
	}
	rows, err := s.q.ListFindingEvents(ctx, db.ListFindingEventsParams{RepositoryID: ref.RepositoryID, Fingerprint: ref.Fingerprint})
	return rows, mapErr(err)
}

// ---- Findings list (dynamic filters, allow-listed sort) ----

// FindingFilter selects findings. Empty fields do not filter.
type FindingFilter struct {
	OrgID        uuid.UUID
	ScanID       *uuid.UUID // a specific scan; nil = latest default-branch scan of each repository
	RepositoryID *uuid.UUID
	Severity     []string
	Scanner      []string
	Status       []string
	Query        string // substring of title, rule or file
	Sort         string // one of FindingSorts, "-" prefix for descending
	Limit        int
	Offset       int
}

// FindingSorts maps API sort keys to SQL. Only these can reach ORDER BY.
var FindingSorts = map[string]string{
	"severity":   "CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END",
	"created_at": "f.created_at",
	"file":       "f.file_path",
	"rule":       "f.rule_id",
	"status":     "f.status",
	"repository": "r.full_name",
}

// FindingRow is a finding as listed by the API.
type FindingRow struct {
	ID            uuid.UUID `json:"id"`
	ScanID        uuid.UUID `json:"scan_id"`
	RepositoryID  uuid.UUID `json:"repository_id"`
	Repository    string    `json:"repository"`
	Scanner       string    `json:"scanner"`
	RuleID        string    `json:"rule_id"`
	Severity      string    `json:"severity"`
	Title         string    `json:"title"`
	File          string    `json:"file"`
	Line          int32     `json:"line"`
	EndLine       int32     `json:"end_line"`
	Snippet       string    `json:"snippet"`
	Message       string    `json:"message"`
	Remediation   string    `json:"remediation"`
	CWE           string    `json:"cwe"`
	Fingerprint   string    `json:"fingerprint"`
	Status        string    `json:"status"`
	IsNew         bool      `json:"is_new"`
	OnChangedLine bool      `json:"on_changed_line"`
	CreatedAt     time.Time `json:"created_at"`
	// Trace is the data-flow path for SAST findings; only GetFinding fills it.
	Trace json.RawMessage `json:"trace,omitempty"`
	// Risk and SLA, computed from the finding, its repository's tags and
	// when the issue was first seen in the repository.
	FirstSeenAt time.Time   `json:"first_seen_at"`
	RiskScore   int         `json:"risk_score"`
	Risk        *risk.Score `json:"risk,omitempty"` // breakdown; detail endpoint only
	DueAt       *time.Time  `json:"due_at"`
	Overdue     bool        `json:"overdue"`
	repoTags    []string
}

// enrich fills risk and SLA fields.
func (x *FindingRow) enrich(now time.Time, detail bool) {
	f := finding.Finding{Scanner: x.Scanner, RuleID: x.RuleID, Severity: x.Severity, Message: x.Message, Remediation: x.Remediation}
	if len(x.Trace) > 2 {
		f.Trace = []finding.TraceStep{{}}
	}
	sc := risk.Compute(risk.FromFinding(f, x.repoTags))
	x.RiskScore = sc.Total
	if detail {
		x.Risk = &sc
	}
	if x.FirstSeenAt.IsZero() {
		x.FirstSeenAt = x.CreatedAt
	}
	if due, ok := risk.Due(x.Severity, x.FirstSeenAt); ok {
		x.DueAt = &due
		x.Overdue = risk.Overdue(x.Severity, x.Status, x.FirstSeenAt, now)
	}
}

// firstSeenSQL is when this issue (repository + fingerprint) first appeared.
const firstSeenSQL = `(SELECT min(f0.created_at) FROM findings f0 WHERE f0.repository_id = f.repository_id AND f0.fingerprint = f.fingerprint)`

// ListFindings returns one page and the total count. The SQL is built from
// fixed fragments and placeholders only; user input never becomes SQL text.
func (s *Store) ListFindings(ctx context.Context, f FindingFilter) ([]FindingRow, int, error) {
	args := []any{f.OrgID}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	where := []string{"f.org_id = $1"}
	if f.ScanID != nil {
		where = append(where, "f.scan_id = "+arg(*f.ScanID))
	} else {
		where = append(where, `f.scan_id IN (
			SELECT DISTINCT ON (repository_id) id FROM scans
			WHERE org_id = $1 AND pr_number IS NULL AND status = 'succeeded'
			ORDER BY repository_id, created_at DESC)`)
	}
	if f.RepositoryID != nil {
		where = append(where, "f.repository_id = "+arg(*f.RepositoryID))
	}
	if len(f.Severity) > 0 {
		where = append(where, "f.severity = ANY("+arg(f.Severity)+")")
	}
	if len(f.Scanner) > 0 {
		where = append(where, "f.scanner = ANY("+arg(f.Scanner)+")")
	}
	if len(f.Status) > 0 {
		where = append(where, "f.status = ANY("+arg(f.Status)+")")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		p := arg("%" + escapeLike(q) + "%")
		where = append(where, "(f.title ILIKE "+p+" OR f.rule_id ILIKE "+p+" OR f.file_path ILIKE "+p+")")
	}
	order := FindingSorts["severity"] + " DESC, f.created_at DESC"
	if f.Sort != "" {
		key, desc := strings.TrimPrefix(f.Sort, "-"), strings.HasPrefix(f.Sort, "-")
		col, ok := FindingSorts[key]
		if !ok {
			return nil, 0, apperr.Invalid("sort", "unknown sort key")
		}
		dir := "ASC"
		if desc {
			dir = "DESC"
		}
		order = col + " " + dir + ", f.id"
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if f.Offset < 0 || f.Offset > 100000 {
		return nil, 0, apperr.Invalid("offset", "must be between 0 and 100000")
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM findings f WHERE "+cond, args...).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	sql := `SELECT f.id, f.scan_id, f.repository_id, r.full_name, f.scanner, f.rule_id, f.severity, f.title, f.file_path,
		f.line, f.end_line, f.snippet, f.message, f.remediation, f.cwe, f.fingerprint, f.status, f.is_new, f.on_changed_line, f.created_at,
		` + firstSeenSQL + `, r.tags
		FROM findings f JOIN repositories r ON r.id = f.repository_id
		WHERE ` + cond + ` ORDER BY ` + order + ` LIMIT ` + arg(limit) + ` OFFSET ` + arg(f.Offset)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (FindingRow, error) {
		var x FindingRow
		err := r.Scan(&x.ID, &x.ScanID, &x.RepositoryID, &x.Repository, &x.Scanner, &x.RuleID, &x.Severity, &x.Title, &x.File,
			&x.Line, &x.EndLine, &x.Snippet, &x.Message, &x.Remediation, &x.CWE, &x.Fingerprint, &x.Status, &x.IsNew, &x.OnChangedLine, &x.CreatedAt,
			&x.FirstSeenAt, &x.repoTags)
		x.enrich(time.Now(), false)
		return x, err
	})
	return out, total, mapErr(err)
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// GetFinding loads one finding.
func (s *Store) GetFinding(ctx context.Context, orgID, id uuid.UUID) (FindingRow, error) {
	rows, _, err := s.listByID(ctx, orgID, id)
	if err != nil {
		return FindingRow{}, err
	}
	if len(rows) == 0 {
		return FindingRow{}, apperr.ErrNotFound
	}
	return rows[0], nil
}

func (s *Store) listByID(ctx context.Context, orgID, id uuid.UUID) ([]FindingRow, int, error) {
	rows, err := s.pool.Query(ctx, `SELECT f.id, f.scan_id, f.repository_id, r.full_name, f.scanner, f.rule_id, f.severity, f.title, f.file_path,
		f.line, f.end_line, f.snippet, f.message, f.remediation, f.cwe, f.fingerprint, f.status, f.is_new, f.on_changed_line, f.created_at, f.trace,
		`+firstSeenSQL+`, r.tags
		FROM findings f JOIN repositories r ON r.id = f.repository_id WHERE f.org_id = $1 AND f.id = $2`, orgID, id)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (FindingRow, error) {
		var x FindingRow
		var trace []byte
		err := r.Scan(&x.ID, &x.ScanID, &x.RepositoryID, &x.Repository, &x.Scanner, &x.RuleID, &x.Severity, &x.Title, &x.File,
			&x.Line, &x.EndLine, &x.Snippet, &x.Message, &x.Remediation, &x.CWE, &x.Fingerprint, &x.Status, &x.IsNew, &x.OnChangedLine, &x.CreatedAt, &trace,
			&x.FirstSeenAt, &x.repoTags)
		if len(trace) > 0 {
			x.Trace = trace
		}
		x.enrich(time.Now(), true)
		return x, err
	})
	return out, len(out), mapErr(err)
}

// ---- Dashboard ----

// Overview holds the KPI cards.
type Overview struct {
	OpenCritical   int      `json:"open_critical"`
	OpenHigh       int      `json:"open_high"`
	NewThisWeek    int      `json:"new_this_week"`
	MeanTimeToFixH *float64 `json:"mean_time_to_fix_hours"` // nil = nothing fixed yet
	ReposCovered   int      `json:"repos_covered"`
	ReposTotal     int      `json:"repos_total"`
}

// Overview computes KPIs over each repository's latest default-branch scan.
func (s *Store) Overview(ctx context.Context, orgID uuid.UUID) (Overview, error) {
	var o Overview
	err := s.pool.QueryRow(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (repository_id) id FROM scans
			WHERE org_id = $1 AND pr_number IS NULL AND status = 'succeeded'
			ORDER BY repository_id, created_at DESC)
		SELECT
			count(*) FILTER (WHERE f.severity = 'critical' AND f.status = 'open'),
			count(*) FILTER (WHERE f.severity = 'high' AND f.status = 'open'),
			count(*) FILTER (WHERE f.is_new AND f.created_at > now() - interval '7 days'),
			(SELECT count(*) FROM latest),
			(SELECT count(*) FROM repositories WHERE org_id = $1),
			(SELECT avg(extract(epoch FROM fixed_at - first_seen_at)) / 3600 FROM finding_triage
			 WHERE org_id = $1 AND status = 'fixed' AND fixed_at IS NOT NULL)
		FROM findings f WHERE f.scan_id IN (SELECT id FROM latest)`, orgID).
		Scan(&o.OpenCritical, &o.OpenHigh, &o.NewThisWeek, &o.ReposCovered, &o.ReposTotal, &o.MeanTimeToFixH)
	return o, mapErr(err)
}

// TrendPoint is one day and severity.
type TrendPoint = db.FindingTrendRow

// Trend returns daily counts since a date.
func (s *Store) Trend(ctx context.Context, orgID uuid.UUID, since time.Time) ([]TrendPoint, error) {
	rows, err := s.q.FindingTrend(ctx, db.FindingTrendParams{OrgID: orgID, Day: pgDate(since)})
	return rows, mapErr(err)
}

// RefreshStats refreshes the trend materialized view.
func (s *Store) RefreshStats(ctx context.Context) error { return mapErr(s.q.RefreshFindingStats(ctx)) }

// RepoSummary is a row of the repositories page.
type RepoSummary struct {
	ID           uuid.UUID  `json:"id"`
	Name         string     `json:"name"`
	URL          string     `json:"url"`
	FailOn       string     `json:"fail_on"`
	LastScanAt   *time.Time `json:"last_scan_at"`
	LastStatus   string     `json:"last_status"`
	OpenFindings int        `json:"open_findings"`
	Critical     int        `json:"critical"`
	High         int        `json:"high"`
	Medium       int        `json:"medium"`
	Low          int        `json:"low"`
}

// RepoSummaries lists repositories with their latest scan and open counts.
func (s *Store) RepoSummaries(ctx context.Context, orgID uuid.UUID) ([]RepoSummary, error) {
	rows, err := s.pool.Query(ctx, `
		WITH last AS (
			SELECT DISTINCT ON (repository_id) repository_id, id, status, created_at FROM scans
			WHERE org_id = $1 ORDER BY repository_id, created_at DESC),
		base AS (
			SELECT DISTINCT ON (repository_id) repository_id, id FROM scans
			WHERE org_id = $1 AND pr_number IS NULL AND status = 'succeeded' ORDER BY repository_id, created_at DESC),
		counts AS (
			SELECT f.repository_id,
				count(*) FILTER (WHERE f.status = 'open') AS open,
				count(*) FILTER (WHERE f.status = 'open' AND f.severity = 'critical') AS c,
				count(*) FILTER (WHERE f.status = 'open' AND f.severity = 'high') AS h,
				count(*) FILTER (WHERE f.status = 'open' AND f.severity = 'medium') AS m,
				count(*) FILTER (WHERE f.status = 'open' AND f.severity = 'low') AS l
			FROM findings f JOIN base b ON b.id = f.scan_id GROUP BY f.repository_id)
		SELECT r.id, r.full_name, r.url, r.fail_on, last.created_at, coalesce(last.status, ''),
			coalesce(c.open, 0), coalesce(c.c, 0), coalesce(c.h, 0), coalesce(c.m, 0), coalesce(c.l, 0)
		FROM repositories r
		LEFT JOIN last ON last.repository_id = r.id
		LEFT JOIN counts c ON c.repository_id = r.id
		WHERE r.org_id = $1 ORDER BY r.full_name`, orgID)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (RepoSummary, error) {
		var x RepoSummary
		err := r.Scan(&x.ID, &x.Name, &x.URL, &x.FailOn, &x.LastScanAt, &x.LastStatus, &x.OpenFindings, &x.Critical, &x.High, &x.Medium, &x.Low)
		return x, err
	})
	return out, mapErr(err)
}

// ScanRow is a row of the scan history page.
type ScanRow struct {
	ID         uuid.UUID  `json:"id"`
	Repository string     `json:"repository"`
	RepoID     uuid.UUID  `json:"repository_id"`
	CommitSHA  string     `json:"commit_sha"`
	Status     string     `json:"status"`
	Trigger    string     `json:"trigger"`
	PRNumber   *int32     `json:"pr_number"`
	Error      string     `json:"error"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Findings   int        `json:"findings"`
}

// ListScanRows lists recent scans with optional repository and status filters.
func (s *Store) ListScanRows(ctx context.Context, orgID uuid.UUID, repoID *uuid.UUID, status string, limit, offset int) ([]ScanRow, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT s.id, r.full_name, r.id, s.commit_sha, s.status, s.trigger, s.pr_number, s.error,
			s.created_at, s.started_at, s.finished_at,
			(SELECT count(*) FROM findings f WHERE f.scan_id = s.id)
		FROM scans s JOIN repositories r ON r.id = s.repository_id
		WHERE s.org_id = $1 AND ($2::uuid IS NULL OR s.repository_id = $2) AND ($3 = '' OR s.status = $3)
		ORDER BY s.created_at DESC, s.id DESC LIMIT $4 OFFSET $5`, orgID, repoID, status, limit, max(offset, 0))
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScanRow, error) {
		var x ScanRow
		err := r.Scan(&x.ID, &x.Repository, &x.RepoID, &x.CommitSHA, &x.Status, &x.Trigger, &x.PRNumber, &x.Error,
			&x.CreatedAt, &x.StartedAt, &x.FinishedAt, &x.Findings)
		return x, err
	})
	return out, mapErr(err)
}

// ScanState is the live status of a scan (for SSE).
type ScanState = db.ScanStatusRow

// ScanState returns a scan's current status.
func (s *Store) ScanState(ctx context.Context, orgID, scanID uuid.UUID) (ScanState, error) {
	r, err := s.q.ScanStatus(ctx, db.ScanStatusParams{ID: scanID, OrgID: orgID})
	return r, mapErr(err)
}

// ScanUpdate is a scan that changed (for the org-wide SSE stream).
type ScanUpdate = db.RecentScanUpdatesRow

// ScanUpdatesSince lists scans updated after t.
func (s *Store) ScanUpdatesSince(ctx context.Context, orgID uuid.UUID, t time.Time) ([]ScanUpdate, error) {
	r, err := s.q.RecentScanUpdates(ctx, db.RecentScanUpdatesParams{OrgID: orgID, UpdatedAt: t})
	return r, mapErr(err)
}

// ---- Audit ----

// AuditEntry is one audit log record.
type AuditEntry struct {
	OrgID      *uuid.UUID
	ActorID    *uuid.UUID
	APIKeyID   *uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	Metadata   map[string]any
	IP         string
	RequestID  string
}

// Audit writes an entry.
func (s *Store) Audit(ctx context.Context, e AuditEntry) error {
	meta, err := json.Marshal(e.Metadata)
	if err != nil || e.Metadata == nil {
		meta = []byte("{}")
	}
	return mapErr(s.q.InsertAudit(ctx, db.InsertAuditParams{
		OrgID: e.OrgID, ActorID: e.ActorID, ApiKeyID: e.APIKeyID, Action: e.Action, TargetType: e.TargetType,
		TargetID: e.TargetID, Metadata: meta, Ip: e.IP, RequestID: e.RequestID,
	}))
}

// AuditRow is an audit entry as listed.
type AuditRow = db.ListAuditRow

// ListAudit lists entries, newest first.
func (s *Store) ListAudit(ctx context.Context, orgID uuid.UUID, action string, beforeID *int64, limit int) ([]AuditRow, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var act *string
	if action != "" {
		act = &action
	}
	rows, err := s.q.ListAudit(ctx, db.ListAuditParams{OrgID: &orgID, Limit: int32(limit), Action: act, BeforeID: beforeID}) //nolint:gosec // clamped
	return rows, mapErr(err)
}

// ---- API keys ----

// APIKey is a stored key (never the secret).
type APIKey = db.ApiKey

// CreateAPIKey stores the hash of key.
func (s *Store) CreateAPIKey(ctx context.Context, orgID uuid.UUID, by *uuid.UUID, name, key, prefix string, scopes []string, expires *time.Time) (uuid.UUID, time.Time, error) {
	r, err := s.q.CreateAPIKey(ctx, db.CreateAPIKeyParams{
		OrgID: orgID, CreatedBy: by, Name: name, Prefix: prefix, Hash: HashToken(key), Scopes: nonNil(scopes), ExpiresAt: expires,
	})
	return r.ID, r.CreatedAt, mapErr(err)
}

// APIKeyByHash looks a key up by the hash of its secret.
func (s *Store) APIKeyByHash(ctx context.Context, hash []byte) (APIKey, error) {
	k, err := s.q.GetAPIKeyByHash(ctx, hash)
	return k, mapErr(err)
}

// TouchAPIKey updates last_used_at (at most once a minute).
func (s *Store) TouchAPIKey(ctx context.Context, id uuid.UUID) error {
	return mapErr(s.q.TouchAPIKey(ctx, id))
}

// APIKeyRow is a key as listed.
type APIKeyRow = db.ListAPIKeysRow

// ListAPIKeys lists an org's keys.
func (s *Store) ListAPIKeys(ctx context.Context, orgID uuid.UUID) ([]APIKeyRow, error) {
	r, err := s.q.ListAPIKeys(ctx, orgID)
	return r, mapErr(err)
}

// RevokeAPIKey revokes a key.
func (s *Store) RevokeAPIKey(ctx context.Context, orgID, id uuid.UUID) error {
	n, err := s.q.RevokeAPIKey(ctx, db.RevokeAPIKeyParams{ID: id, OrgID: orgID})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return apperr.ErrNotFound
	}
	return nil
}

// ---- Settings ----

// NotificationSettings are an org's alert settings.
type NotificationSettings struct {
	Enabled      bool     `json:"enabled"`
	MinSeverity  string   `json:"min_severity"`
	SlackWebhook string   `json:"-"`
	EmailTo      []string `json:"email_to"`
}

// GetNotificationSettings returns settings (defaults when unset).
func (s *Store) GetNotificationSettings(ctx context.Context, orgID uuid.UUID) (NotificationSettings, error) {
	r, err := s.q.GetNotificationSettings(ctx, orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return NotificationSettings{Enabled: false, MinSeverity: "high", EmailTo: []string{}}, nil
	}
	if err != nil {
		return NotificationSettings{}, mapErr(err)
	}
	return NotificationSettings{Enabled: r.Enabled, MinSeverity: r.MinSeverity, SlackWebhook: r.SlackWebhook, EmailTo: r.EmailTo}, nil
}

// SaveNotificationSettings stores settings.
func (s *Store) SaveNotificationSettings(ctx context.Context, orgID uuid.UUID, n NotificationSettings) error {
	return mapErr(s.q.UpsertNotificationSettings(ctx, db.UpsertNotificationSettingsParams{
		OrgID: orgID, Enabled: n.Enabled, MinSeverity: n.MinSeverity, SlackWebhook: n.SlackWebhook, EmailTo: nonNil(n.EmailTo),
	}))
}

// RepoSettings are per-repository scan settings.
type RepoSettings struct {
	FailOn          string          `json:"fail_on"`
	EnabledScanners []string        `json:"enabled_scanners"`
	IgnoredPaths    []string        `json:"ignored_paths"`
	DisabledRules   map[string]bool `json:"-"`
}

// GetRepoSettings loads settings and rule toggles.
func (s *Store) GetRepoSettings(ctx context.Context, orgID, repoID uuid.UUID) (RepoSettings, error) {
	r, err := s.q.GetRepoSettings(ctx, db.GetRepoSettingsParams{ID: repoID, OrgID: orgID})
	if err != nil {
		return RepoSettings{}, mapErr(err)
	}
	rules, err := s.q.ListRuleSettings(ctx, repoID)
	if err != nil {
		return RepoSettings{}, mapErr(err)
	}
	out := RepoSettings{FailOn: r.FailOn, EnabledScanners: r.EnabledScanners, IgnoredPaths: r.IgnoredPaths, DisabledRules: map[string]bool{}}
	for _, rs := range rules {
		if !rs.Enabled {
			out.DisabledRules[rs.RuleID] = true
		}
	}
	return out, nil
}

// SaveRepoSettings updates settings.
func (s *Store) SaveRepoSettings(ctx context.Context, orgID, repoID uuid.UUID, rs RepoSettings) error {
	n, err := s.q.UpdateRepoSettings(ctx, db.UpdateRepoSettingsParams{
		ID: repoID, OrgID: orgID, FailOn: rs.FailOn, EnabledScanners: nonNil(rs.EnabledScanners), IgnoredPaths: nonNil(rs.IgnoredPaths),
	})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return apperr.ErrNotFound
	}
	return nil
}

// RuleToggles returns rule_id -> enabled overrides for a repository.
func (s *Store) RuleToggles(ctx context.Context, repoID uuid.UUID) (map[string]bool, error) {
	rows, err := s.q.ListRuleSettings(ctx, repoID)
	if err != nil {
		return nil, mapErr(err)
	}
	out := map[string]bool{}
	for _, r := range rows {
		out[r.RuleID] = r.Enabled
	}
	return out, nil
}

// SetRule toggles a rule for a repository (the repository must be in the org).
func (s *Store) SetRule(ctx context.Context, orgID, repoID uuid.UUID, ruleID string, enabled bool) error {
	if _, err := s.q.GetRepoSettings(ctx, db.GetRepoSettingsParams{ID: repoID, OrgID: orgID}); err != nil {
		return mapErr(err)
	}
	return mapErr(s.q.UpsertRuleSetting(ctx, db.UpsertRuleSettingParams{RepositoryID: repoID, RuleID: ruleID, Enabled: enabled}))
}

func pgDate(t time.Time) pgtype.Date { return pgtype.Date{Time: t, Valid: true} }
