// Package ingest receives GitHub webhooks, verifies them, records them once,
// and turns code changes into ScanRequested messages via the outbox.
package ingest

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/Monster-yk/cerberus/internal/queue"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/telemetry"
)

// Tx is the set of writes a webhook may make atomically with recording its delivery.
type Tx interface {
	UpsertInstallation(ctx context.Context, installationID int64, acct store.GitHubAccount) (uuid.UUID, error)
	SetInstallationSuspended(ctx context.Context, installationID int64, suspended bool) error
	DeleteInstallation(ctx context.Context, installationID int64) error
	InstallationOrg(ctx context.Context, installationID int64) (orgID uuid.UUID, active bool, err error)
	UpsertRepo(ctx context.Context, orgID uuid.UUID, installationID int64, r store.GitHubRepo) (uuid.UUID, error)
	DetachRepo(ctx context.Context, githubID int64) error
	Enqueue(ctx context.Context, subject, msgID string, v any) error
}

// Store records deliveries exactly once.
type Store interface {
	ProcessDelivery(ctx context.Context, deliveryID, event string, fn func(Tx) error) (duplicate bool, err error)
}

// PGStore adapts *store.Store to Store.
type PGStore struct{ *store.Store }

// ProcessDelivery implements Store.
func (p PGStore) ProcessDelivery(ctx context.Context, id, event string, fn func(Tx) error) (bool, error) {
	return p.Store.ProcessDelivery(ctx, id, event, func(tx *store.Tx) error { return fn(tx) })
}

// Handler serves POST /webhooks/github.
type Handler struct {
	Secret []byte
	Store  Store
}

var errIgnored = errors.New("ignored")

// ServeHTTP verifies, de-duplicates and processes one delivery.
//
// Status codes matter to GitHub: 2xx stops retries, 5xx makes GitHub redeliver.
func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := httpx.LoggerFrom(r.Context())

	d, err := github.ReadDelivery(r, h.Secret)
	if err != nil {
		log.Warn("webhook rejected", "err", err)
		telemetry.WebhooksReceived.WithLabelValues("unknown", "rejected").Inc()
		httpx.WriteProblem(w, r, http.StatusUnauthorized, "Unauthorized", "Invalid webhook signature.", nil)
		return
	}
	log = log.With("event", d.Event, "delivery", d.ID)

	ev, err := github.Parse(d.Event, d.Body)
	if err != nil {
		log.Warn("webhook payload invalid", "err", err)
		telemetry.WebhooksReceived.WithLabelValues("unknown", "malformed").Inc()
		httpx.BadRequest(w, r, "Malformed payload.", nil)
		return
	}
	if ev == nil {
		log.Info("webhook event ignored")
		// The event header is not signed: only known events become label values.
		telemetry.WebhooksReceived.WithLabelValues("other", "ignored").Inc()
		httpx.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "ignored"})
		return
	}

	outcome := "processed"
	dup, err := h.Store.ProcessDelivery(r.Context(), d.ID, d.Event, func(tx Tx) error {
		err := handle(r.Context(), tx, d.ID, ev)
		if errors.Is(err, errIgnored) {
			outcome = "ignored"
			return nil // still record the delivery so retries are cheap
		}
		return err
	})
	if err != nil {
		log.Error("webhook processing failed", "err", err)
		telemetry.WebhooksReceived.WithLabelValues(d.Event, "error").Inc()
		httpx.Internal(w, r) // GitHub will redeliver
		return
	}
	if dup {
		outcome = "duplicate"
	}
	log.Info("webhook handled", "outcome", outcome)
	telemetry.WebhooksReceived.WithLabelValues(d.Event, outcome).Inc()
	httpx.WriteJSON(w, http.StatusAccepted, map[string]string{"status": outcome})
}

func handle(ctx context.Context, tx Tx, deliveryID string, ev any) error {
	switch e := ev.(type) {
	case *github.InstallationEvent:
		return handleInstallation(ctx, tx, e)
	case *github.InstallationRepositoriesEvent:
		return handleInstallationRepos(ctx, tx, e)
	case *github.PullRequestEvent:
		if !e.ShouldScan() {
			return errIgnored
		}
		pr := e.PullRequest
		return requestScan(ctx, tx, deliveryID, e.Installation.ID, e.Repository, queue.ScanRequested{
			CommitSHA: pr.Head.SHA, Trigger: "pull_request", PRNumber: e.Number,
			HeadRef: pr.Head.Ref, BaseRef: pr.Base.Ref, BaseSHA: pr.Base.SHA,
		})
	case *github.PushEvent:
		if !e.IsDefaultBranch() || strings.Trim(e.After, "0") == "" {
			return errIgnored
		}
		// Baseline scan of the default branch: tells later PR scans what already existed.
		return requestScan(ctx, tx, deliveryID, e.Installation.ID, e.Repository, queue.ScanRequested{
			CommitSHA: e.After, Trigger: "push", HeadRef: e.Repository.DefaultBranch,
		})
	}
	return errIgnored
}

func handleInstallation(ctx context.Context, tx Tx, e *github.InstallationEvent) error {
	id := e.Installation.ID
	acct := store.GitHubAccount{ID: e.Installation.Account.ID, Login: e.Installation.Account.Login, Type: e.Installation.Account.Type}
	switch e.Action {
	case "created", "new_permissions_accepted", "unsuspend":
		orgID, err := tx.UpsertInstallation(ctx, id, acct)
		if err != nil {
			return err
		}
		for _, r := range e.Repositories {
			if _, err := tx.UpsertRepo(ctx, orgID, id, store.GitHubRepo{ID: r.ID, FullName: r.FullName, Private: r.Private}); err != nil {
				return err
			}
		}
		return nil
	case "suspend":
		return tx.SetInstallationSuspended(ctx, id, true)
	case "deleted":
		return tx.DeleteInstallation(ctx, id)
	}
	return errIgnored
}

func handleInstallationRepos(ctx context.Context, tx Tx, e *github.InstallationRepositoriesEvent) error {
	id := e.Installation.ID
	acct := store.GitHubAccount{ID: e.Installation.Account.ID, Login: e.Installation.Account.Login, Type: e.Installation.Account.Type}
	orgID, err := tx.UpsertInstallation(ctx, id, acct)
	if err != nil {
		return err
	}
	for _, r := range e.RepositoriesAdded {
		if _, err := tx.UpsertRepo(ctx, orgID, id, store.GitHubRepo{ID: r.ID, FullName: r.FullName, Private: r.Private}); err != nil {
			return err
		}
	}
	for _, r := range e.RepositoriesRemoved {
		if err := tx.DetachRepo(ctx, r.ID); err != nil {
			return err
		}
	}
	return nil
}

func requestScan(ctx context.Context, tx Tx, deliveryID string, installationID int64, repo github.Repo, req queue.ScanRequested) error {
	orgID, active, err := tx.InstallationOrg(ctx, installationID)
	if err != nil {
		return err
	}
	if orgID == uuid.Nil {
		// We missed the installation event (e.g. ingest was down); learn it from this one.
		if orgID, err = tx.UpsertInstallation(ctx, installationID, store.GitHubAccount{
			ID: repo.Owner.ID, Login: repo.Owner.Login, Type: repo.Owner.Type,
		}); err != nil {
			return err
		}
	} else if !active {
		return errIgnored // suspended installation
	}

	repoID, err := tx.UpsertRepo(ctx, orgID, installationID, store.GitHubRepo{
		ID: repo.ID, FullName: repo.FullName, Private: repo.Private, DefaultBranch: repo.DefaultBranch,
	})
	if err != nil {
		return err
	}

	req.Version = queue.Version
	req.RequestID = deliveryID
	req.OrgID = orgID
	req.RepositoryID = repoID
	req.InstallationID = installationID
	req.Repo = repo.FullName
	return tx.Enqueue(ctx, queue.SubjectScanRequested, "req-"+deliveryID, req)
}
