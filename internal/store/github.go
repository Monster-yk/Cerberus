package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/store/db"
	"github.com/Monster-yk/cerberus/internal/telemetry"
)

// GitHubAccount identifies the user or organisation that installed the App.
type GitHubAccount struct {
	ID    int64
	Login string
	Type  string
}

// GitHubRepo is the repository data Cerberus keeps from webhook payloads.
type GitHubRepo struct {
	ID            int64
	FullName      string
	Private       bool
	DefaultBranch string // "" keeps the stored value
}

// Tx exposes the writes a webhook handler may make inside one transaction.
type Tx struct {
	q *db.Queries
}

// ProcessDelivery records a webhook delivery and runs fn in the same
// transaction. If the delivery was already processed it returns
// duplicate=true without calling fn, so GitHub's retries are harmless.
func (s *Store) ProcessDelivery(ctx context.Context, deliveryID, event string, fn func(tx *Tx) error) (duplicate bool, err error) {
	err = s.InTx(ctx, func(q *db.Queries) error {
		n, err := q.RecordDelivery(ctx, db.RecordDeliveryParams{DeliveryID: deliveryID, Event: event})
		if err != nil {
			return err
		}
		if n == 0 {
			duplicate = true
			return nil
		}
		return fn(&Tx{q: q})
	})
	return duplicate, mapErr(err)
}

// UpsertInstallation creates or refreshes the org for the account and the installation row.
func (t *Tx) UpsertInstallation(ctx context.Context, installationID int64, acct GitHubAccount) (uuid.UUID, error) {
	orgID, err := t.q.UpsertOrgForAccount(ctx, db.UpsertOrgForAccountParams{
		Slug:            "gh-" + strings.ToLower(acct.Login),
		Name:            acct.Login,
		GithubAccountID: &acct.ID,
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("upsert org: %w", err)
	}
	err = t.q.UpsertInstallation(ctx, db.UpsertInstallationParams{
		ID: installationID, OrgID: orgID, AccountLogin: acct.Login, AccountType: acct.Type,
	})
	return orgID, err
}

// SetInstallationSuspended records suspend/unsuspend.
func (t *Tx) SetInstallationSuspended(ctx context.Context, installationID int64, suspended bool) error {
	return t.q.SetInstallationSuspended(ctx, db.SetInstallationSuspendedParams{ID: installationID, Suspended: suspended})
}

// DeleteInstallation removes the installation; its repositories are kept but detached.
func (t *Tx) DeleteInstallation(ctx context.Context, installationID int64) error {
	return t.q.DeleteInstallation(ctx, installationID)
}

// InstallationOrg returns the org of a known installation.
func (t *Tx) InstallationOrg(ctx context.Context, installationID int64) (uuid.UUID, bool, error) {
	inst, err := t.q.GetInstallation(ctx, installationID)
	if err != nil {
		if isNotFound(err) {
			return uuid.Nil, false, nil
		}
		return uuid.Nil, false, err
	}
	return inst.OrgID, !inst.Suspended, nil
}

// UpsertRepo creates or updates a GitHub repository under the org.
func (t *Tx) UpsertRepo(ctx context.Context, orgID uuid.UUID, installationID int64, r GitHubRepo) (uuid.UUID, error) {
	row, err := t.q.UpsertGitHubRepository(ctx, db.UpsertGitHubRepositoryParams{
		OrgID:          orgID,
		FullName:       r.FullName,
		Url:            "https://github.com/" + r.FullName,
		DefaultBranch:  r.DefaultBranch,
		GithubID:       &r.ID,
		InstallationID: &installationID,
		Private:        r.Private,
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("upsert repo %s: %w", r.FullName, err)
	}
	return row.ID, nil
}

// DetachRepo marks a repository as no longer covered by an installation.
func (t *Tx) DetachRepo(ctx context.Context, githubID int64) error {
	return t.q.DetachRepository(ctx, &githubID)
}

// Enqueue writes a message to the outbox; the relay publishes it after commit.
func (t *Tx) Enqueue(ctx context.Context, subject, msgID string, v any) error {
	return enqueue(ctx, t.q, subject, msgID, v)
}

func enqueue(ctx context.Context, q *db.Queries, subject, msgID string, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return q.InsertOutbox(ctx, db.InsertOutboxParams{MsgID: msgID, Subject: subject, Payload: payload, TraceParent: telemetry.TraceParent(ctx)})
}
