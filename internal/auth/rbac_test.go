package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
)

func TestCanMatrix(t *testing.T) {
	key := uuid.New()
	cases := []struct {
		p    Principal
		a    Action
		want bool
	}{
		{Principal{Role: RoleViewer}, FindingsRead, true},
		{Principal{Role: RoleViewer}, FindingsTriage, false},
		{Principal{Role: RoleMember}, FindingsTriage, true},
		{Principal{Role: RoleMember}, ReposSettings, false},
		{Principal{Role: RoleAdmin}, ReposSettings, true},
		{Principal{Role: RoleAdmin}, MembersInvite, true},
		{Principal{Role: RoleAdmin}, MembersSetOwner, false},
		{Principal{Role: RoleOwner}, MembersSetOwner, true},
		{Principal{Role: RoleOwner}, Action("nope"), false},
		{Principal{Role: ""}, FindingsRead, false},
		// API keys are capped by scope whatever the role.
		{Principal{Role: RoleOwner, APIKeyID: &key, Scopes: []string{"read"}}, FindingsRead, true},
		{Principal{Role: RoleOwner, APIKeyID: &key, Scopes: []string{"read"}}, FindingsTriage, false},
		{Principal{Role: RoleOwner, APIKeyID: &key, Scopes: []string{"write"}}, FindingsTriage, true},
		{Principal{Role: RoleOwner, APIKeyID: &key, Scopes: []string{"write"}}, KeysManage, false},
		{Principal{Role: RoleAdmin, APIKeyID: &key, Scopes: []string{"admin"}}, KeysManage, true},
	}
	for _, c := range cases {
		if got := Can(c.p, c.a); got != c.want {
			t.Errorf("Can(%s, scopes %v, %s) = %v", c.p.Role, c.p.Scopes, c.a, got)
		}
	}
	for _, row := range Matrix() {
		if roleRank[row.MinRole] == 0 || row.Scope == "" {
			t.Fatalf("bad row %+v", row)
		}
	}
}

func TestAuthorize(t *testing.T) {
	if err := Authorize(context.Background(), FindingsRead); !errors.Is(err, apperr.ErrUnauthorized) {
		t.Fatal(err)
	}
	ctx := With(context.Background(), Principal{Role: RoleViewer})
	if err := Authorize(ctx, FindingsTriage); !errors.Is(err, apperr.ErrForbidden) {
		t.Fatal(err)
	}
	if err := Authorize(ctx, FindingsRead); err != nil {
		t.Fatal(err)
	}
}
