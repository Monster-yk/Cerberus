package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/quota"
)

// ---- Quotas ----

// OrgQuota returns an org's quota overrides (zero = default).
func (s *Store) OrgQuota(ctx context.Context, org uuid.UUID) (quota.Limits, error) {
	var a, b, c *int32
	err := s.pool.QueryRow(ctx, `SELECT scans_per_day, max_repos, api_rpm FROM org_quotas WHERE org_id = $1`, org).Scan(&a, &b, &c)
	if errors.Is(err, pgx.ErrNoRows) {
		return quota.Limits{}, nil
	}
	if err != nil {
		return quota.Limits{}, mapErr(err)
	}
	return quota.Limits{ScansPerDay: deref(a), MaxRepos: deref(b), APIRPM: deref(c)}, nil
}

func deref(p *int32) int {
	if p == nil {
		return 0
	}
	return int(*p)
}

func nullPos(v int) *int32 {
	if v <= 0 {
		return nil
	}
	x := int32(min(v, 1<<30)) //nolint:gosec // clamped
	return &x
}

// SetOrgQuota stores overrides; zero fields reset to the default.
func (s *Store) SetOrgQuota(ctx context.Context, org uuid.UUID, l quota.Limits) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO org_quotas (org_id, scans_per_day, max_repos, api_rpm) VALUES ($1, $2, $3, $4)
		ON CONFLICT (org_id) DO UPDATE SET scans_per_day = EXCLUDED.scans_per_day, max_repos = EXCLUDED.max_repos,
		api_rpm = EXCLUDED.api_rpm, updated_at = now()`, org, nullPos(l.ScansPerDay), nullPos(l.MaxRepos), nullPos(l.APIRPM))
	return mapErr(err)
}

// CheckScanQuota returns a quota.ErrExceeded error when the org has created
// its daily allowance of scans (rolling 24 hours).
func (s *Store) CheckScanQuota(ctx context.Context, org uuid.UUID, def quota.Limits) error {
	l, err := s.OrgQuota(ctx, org)
	if err != nil {
		return err
	}
	l = l.Merge(def)
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE org_id = $1 AND created_at > now() - interval '24 hours'`, org).Scan(&n); err != nil {
		return mapErr(err)
	}
	if n >= l.ScansPerDay {
		return quota.Exceeded("scans per day", l.ScansPerDay)
	}
	return nil
}

// CheckRepoQuota returns a quota.ErrExceeded error at the repository limit.
func (s *Store) CheckRepoQuota(ctx context.Context, org uuid.UUID, def quota.Limits) error {
	l, err := s.OrgQuota(ctx, org)
	if err != nil {
		return err
	}
	l = l.Merge(def)
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM repositories WHERE org_id = $1`, org).Scan(&n); err != nil {
		return mapErr(err)
	}
	if n >= l.MaxRepos {
		return quota.Exceeded("repositories", l.MaxRepos)
	}
	return nil
}

// ---- Members ----

// Member is one person in an org.
type Member struct {
	UserID    uuid.UUID `json:"user_id"`
	Login     string    `json:"login"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

// ListMembers returns the org's members, owners first.
func (s *Store) ListMembers(ctx context.Context, org uuid.UUID) ([]Member, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.id, u.login, u.name, m.role, m.created_at FROM memberships m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1
		ORDER BY array_position(ARRAY['owner','admin','member','viewer'], m.role), lower(u.login)`, org)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Member, error) {
		var m Member
		return m, r.Scan(&m.UserID, &m.Login, &m.Name, &m.Role, &m.CreatedAt)
	})
	return out, mapErr(err)
}

// ErrLastOwner is returned when a change would leave an org without an owner.
var ErrLastOwner = apperr.Invalid("role", "an organisation must keep at least one owner")

// SetMemberRole changes a member's role, refusing to demote the last owner.
func (s *Store) SetMemberRole(ctx context.Context, org, user uuid.UUID, role string) error {
	return s.memberChange(ctx, org, user, func(tx pgx.Tx) (pgconnTag, error) {
		return tx.Exec(ctx, `UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2`, org, user, role)
	}, role != "owner")
}

// RemoveMember deletes a membership, refusing to remove the last owner, and
// ends the user's sessions in that org.
func (s *Store) RemoveMember(ctx context.Context, org, user uuid.UUID) error {
	return s.memberChange(ctx, org, user, func(tx pgx.Tx) (pgconnTag, error) {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND org_id = $2`, user, org); err != nil {
			return pgconnTag{}, err
		}
		return tx.Exec(ctx, `DELETE FROM memberships WHERE org_id = $1 AND user_id = $2`, org, user)
	}, true)
}

type pgconnTag = pgconn.CommandTag

func (s *Store) memberChange(ctx context.Context, org, user uuid.UUID, fn func(pgx.Tx) (pgconnTag, error), losesOwner bool) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return mapErr(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Lock the org's memberships so two concurrent demotions can't both pass.
	var current string
	err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, org, user).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return apperr.ErrNotFound
	}
	if err != nil {
		return mapErr(err)
	}
	if current == "owner" && losesOwner {
		var owners int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM memberships WHERE org_id = $1 AND role = 'owner' FOR UPDATE) o`, org).Scan(&owners); err != nil {
			return mapErr(err)
		}
		if owners <= 1 {
			return ErrLastOwner
		}
	}
	tag, err := fn(tx)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return apperr.ErrNotFound
	}
	return mapErr(tx.Commit(ctx))
}

// ---- Invitations ----

// Invitation invites a GitHub user into an org.
type Invitation struct {
	ID          uuid.UUID  `json:"id"`
	GitHubLogin string     `json:"github_login"`
	Role        string     `json:"role"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	AcceptedAt  *time.Time `json:"accepted_at"`
}

// CreateInvitation records an open invitation; inviting the same login
// twice while one is open is a conflict.
func (s *Store) CreateInvitation(ctx context.Context, org uuid.UUID, login, role string, by *uuid.UUID) (Invitation, error) {
	var inv Invitation
	err := s.pool.QueryRow(ctx, `INSERT INTO invitations (org_id, github_login, role, invited_by) VALUES ($1, $2, $3, $4)
		RETURNING id, github_login, role, created_at, expires_at, accepted_at`, org, login, role, by).
		Scan(&inv.ID, &inv.GitHubLogin, &inv.Role, &inv.CreatedAt, &inv.ExpiresAt, &inv.AcceptedAt)
	return inv, mapErr(err)
}

// ListInvitations returns open and recently accepted invitations.
func (s *Store) ListInvitations(ctx context.Context, org uuid.UUID) ([]Invitation, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, github_login, role, created_at, expires_at, accepted_at FROM invitations
		WHERE org_id = $1 AND (accepted_at IS NULL OR accepted_at > now() - interval '30 days') ORDER BY created_at DESC LIMIT 200`, org)
	if err != nil {
		return nil, mapErr(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Invitation, error) {
		var i Invitation
		return i, r.Scan(&i.ID, &i.GitHubLogin, &i.Role, &i.CreatedAt, &i.ExpiresAt, &i.AcceptedAt)
	})
	return out, mapErr(err)
}

// RevokeInvitation deletes an open invitation.
func (s *Store) RevokeInvitation(ctx context.Context, org, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM invitations WHERE org_id = $1 AND id = $2 AND accepted_at IS NULL`, org, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return apperr.ErrNotFound
	}
	return nil
}

// AcceptInvitations turns the open, unexpired invitations for a GitHub login
// into memberships. It runs at login, in system scope (no tenant yet).
// An existing membership keeps its role.
func (s *Store) AcceptInvitations(ctx context.Context, userID uuid.UUID, login string) (int, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, mapErr(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `UPDATE invitations SET accepted_at = now()
		WHERE lower(github_login) = lower($1) AND accepted_at IS NULL AND expires_at > now()
		RETURNING org_id, role`, login)
	if err != nil {
		return 0, mapErr(err)
	}
	type acc struct {
		org  uuid.UUID
		role string
	}
	accepted, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (acc, error) {
		var a acc
		return a, r.Scan(&a.org, &a.role)
	})
	if err != nil {
		return 0, mapErr(err)
	}
	for _, a := range accepted {
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, a.org, userID, a.role); err != nil {
			return 0, mapErr(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_log (org_id, actor_id, action, target_type, target_id) VALUES ($1, $2, 'member.joined', 'role', $3)`,
			a.org, userID, a.role); err != nil {
			return 0, mapErr(err)
		}
	}
	return len(accepted), mapErr(tx.Commit(ctx))
}
