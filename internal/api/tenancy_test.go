package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/quota"
	"github.com/Monster-yk/cerberus/internal/store"
)

// fakeTenancy adds TenancyStore to fakeDash; data is keyed by org so the
// tests can check cross-org requests miss.
type fakeTenancy struct {
	*fakeDash
	members map[uuid.UUID][]store.Member
	invites map[uuid.UUID][]store.Invitation
	quotas  map[uuid.UUID]quota.Limits
}

func (f *fakeTenancy) ListMembers(_ context.Context, org uuid.UUID) ([]store.Member, error) {
	return f.members[org], nil
}

func (f *fakeTenancy) find(org, user uuid.UUID) *store.Member {
	for i := range f.members[org] {
		if f.members[org][i].UserID == user {
			return &f.members[org][i]
		}
	}
	return nil
}

func (f *fakeTenancy) SetMemberRole(_ context.Context, org, user uuid.UUID, role string) error {
	m := f.find(org, user)
	if m == nil {
		return apperr.ErrNotFound
	}
	m.Role = role
	return nil
}

func (f *fakeTenancy) RemoveMember(_ context.Context, org, user uuid.UUID) error {
	if f.find(org, user) == nil {
		return apperr.ErrNotFound
	}
	return nil
}

func (f *fakeTenancy) CreateInvitation(_ context.Context, org uuid.UUID, login, role string, _ *uuid.UUID) (store.Invitation, error) {
	inv := store.Invitation{ID: uuid.New(), GitHubLogin: login, Role: role}
	f.invites[org] = append(f.invites[org], inv)
	return inv, nil
}

func (f *fakeTenancy) ListInvitations(_ context.Context, org uuid.UUID) ([]store.Invitation, error) {
	return f.invites[org], nil
}

func (f *fakeTenancy) RevokeInvitation(_ context.Context, org, id uuid.UUID) error {
	for _, i := range f.invites[org] {
		if i.ID == id {
			return nil
		}
	}
	return apperr.ErrNotFound
}

func (f *fakeTenancy) OrgQuota(_ context.Context, org uuid.UUID) (quota.Limits, error) {
	return f.quotas[org], nil
}

func (f *fakeTenancy) SetOrgQuota(_ context.Context, org uuid.UUID, l quota.Limits) error {
	f.quotas[org] = l
	return nil
}

func newFakeTenancy() (*fakeTenancy, uuid.UUID, uuid.UUID, uuid.UUID) {
	org, other := uuid.New(), uuid.New()
	owner, admin := uuid.New(), uuid.New()
	f := &fakeTenancy{
		fakeDash: &fakeDash{org: org, statuses: map[uuid.UUID]string{}},
		members: map[uuid.UUID][]store.Member{
			org:   {{UserID: owner, Login: "own", Role: "owner"}, {UserID: admin, Login: "adm", Role: "admin"}},
			other: {{UserID: uuid.New(), Login: "x", Role: "owner"}},
		},
		invites: map[uuid.UUID][]store.Invitation{other: {{ID: uuid.New(), GitHubLogin: "y"}}},
		quotas:  map[uuid.UUID]quota.Limits{},
	}
	return f, other, owner, admin
}

func tenancyRouter(f *fakeTenancy, role string) http.Handler {
	return dashRouterFor(f, f.org, role)
}

func TestInvitationsValidateAndAudit(t *testing.T) {
	f, _, _, _ := newFakeTenancy()
	h := tenancyRouter(f, "admin")
	for body, want := range map[string]int{
		`{"github_login":"@octocat","role":"member"}`: http.StatusCreated,
		`{"github_login":"bad name"}`:                 http.StatusBadRequest,
		`{"github_login":"x","role":"owner"}`:         http.StatusBadRequest,
	} {
		if rec := dreq(h, "POST", "/invitations", body); rec.Code != want {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if len(f.invites[f.org]) != 1 || f.invites[f.org][0].GitHubLogin != "octocat" {
		t.Fatalf("%+v", f.invites)
	}
	if rec := dreq(tenancyRouter(f, "member"), "POST", "/invitations", `{"github_login":"a"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("member invite: %d", rec.Code)
	}
	if !strings.Contains(strings.Join(f.audits, ","), "member.invite") {
		t.Fatal(f.audits)
	}
}

func TestCrossOrgIDsMiss(t *testing.T) {
	f, other, _, _ := newFakeTenancy()
	h := tenancyRouter(f, "owner")
	if rec := dreq(h, "DELETE", "/invitations/"+f.invites[other][0].ID.String(), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke other org's invite: %d", rec.Code)
	}
	if rec := dreq(h, "DELETE", "/members/"+f.members[other][0].UserID.String(), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("remove other org's member: %d", rec.Code)
	}
	rec := dreq(h, "GET", "/members", "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `"x"`) {
		t.Fatalf("members leak: %s", rec.Body)
	}
}

func TestAdminsCannotTouchOwners(t *testing.T) {
	f, _, owner, admin := newFakeTenancy()
	h := tenancyRouter(f, "admin")
	if rec := dreq(h, "PATCH", "/members/"+owner.String(), `{"role":"viewer"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("admin demoting owner: %d", rec.Code)
	}
	if rec := dreq(h, "PATCH", "/members/"+admin.String(), `{"role":"owner"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("admin granting owner: %d", rec.Code)
	}
	if rec := dreq(tenancyRouter(f, "owner"), "PATCH", "/members/"+admin.String(), `{"role":"owner"}`); rec.Code != http.StatusNoContent {
		t.Fatalf("owner granting owner: %d", rec.Code)
	}
}

func TestQuotasOwnerOnly(t *testing.T) {
	f, _, _, _ := newFakeTenancy()
	if rec := dreq(tenancyRouter(f, "admin"), "PUT", "/quotas", `{"api_rpm":10}`); rec.Code != http.StatusForbidden {
		t.Fatalf("admin: %d", rec.Code)
	}
	h := tenancyRouter(f, "owner")
	if rec := dreq(h, "PUT", "/quotas", `{"api_rpm":-1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("neg: %d", rec.Code)
	}
	if rec := dreq(h, "PUT", "/quotas", `{"api_rpm":10}`); rec.Code != http.StatusNoContent || f.quotas[f.org].APIRPM != 10 {
		t.Fatalf("set: %d", rec.Code)
	}
	rec := dreq(h, "GET", "/quotas", "")
	if !strings.Contains(rec.Body.String(), `"api_rpm":10`) {
		t.Fatal(rec.Body)
	}
	rec = dreq(tenancyRouter(f, "viewer"), "GET", "/permissions", "")
	if !strings.Contains(rec.Body.String(), `"action":"findings:read","min_role":"viewer","key_scope":"read","allowed":true`) {
		t.Fatal(rec.Body)
	}
}
