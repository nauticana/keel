package user

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/nauticana/keel/actiontoken"
	"github.com/nauticana/keel/idempotency"
)

// newInvitation has user 8 in partner 11 as the inviter and verified account
// 7 at a@x.io outside it.
func newInvitation(t *testing.T) (*StaffInvitation, *memStore, *capturedMail) {
	store := staffStore()
	store.addAccount(7, "a@x.io", UserStatusActive)
	store.addAccount(5, "new@x.io", UserStatusActive)
	store.accounts[5].verifiedBy = ""
	mail := &capturedMail{}
	return &StaffInvitation{
		Users:     newLocalUserService(t, store),
		Tokens:    &actiontoken.Service{DB: memRepo{store: store}, Ledger: &idempotency.MemoryLedger{}},
		Mail:      mail,
		AcceptURL: "https://app.test/invite",
	}, store, mail
}

func inviteLink(t *testing.T, body string) (token, invitation string) {
	t.Helper()
	i := strings.Index(body, "https://app.test/invite?")
	if i < 0 {
		t.Fatalf("no link in %q", body)
	}
	u, err := url.Parse(strings.Fields(body[i:])[0])
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("token"), u.Query().Get("invitation")
}

func TestInviteJoinsAndGrantsOnce(t *testing.T) {
	inv, store, mail := newInvitation(t)
	ctx := context.Background()
	delete(store.members, [2]int64{7, 11})
	if err := inv.Invite(ctx, 11, 8, " A@x.io ", []string{"PARTNER_STAFF", "PARTNER_STAFF"}); err != nil {
		t.Fatal(err)
	}
	token, invitation := inviteLink(t, mail.body)
	var payload staffInvite
	if err := json.Unmarshal([]byte(invitation), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.PartnerID != 11 || payload.ActorID != 8 || !slices.Equal(payload.Roles, []string{"PARTNER_STAFF"}) || mail.to[0] != "a@x.io" {
		t.Fatalf("invitation %q to %v", invitation, mail.to)
	}
	if err := inv.Accept(ctx, 7, token, strings.Replace(invitation, "PARTNER_STAFF", "OTHER", 1)); !errors.Is(err, actiontoken.ErrInvalid) {
		t.Errorf("tampered roles: %v", err)
	}
	for range 2 {
		if err := inv.Accept(ctx, 7, token, invitation); err != nil {
			t.Fatal(err)
		}
	}
	if len(store.joins) != 1 || !store.roles[7]["PARTNER_STAFF"] {
		t.Errorf("joins %v, roles %v", store.joins, store.roles[7])
	}
}

func TestInviteAcceptedByAnotherAccountIsRefused(t *testing.T) {
	inv, store, mail := newInvitation(t)
	ctx := context.Background()
	if err := inv.Invite(ctx, 11, 8, "a@x.io", nil); err != nil {
		t.Fatal(err)
	}
	token, invitation := inviteLink(t, mail.body)
	if err := inv.Accept(ctx, 9, token, invitation); !errors.Is(err, ErrInviteRefused) {
		t.Fatalf("another account: %v", err)
	}
	if err := inv.Accept(ctx, 7, token, invitation); !errors.Is(err, ErrInviteRefused) {
		t.Errorf("a refused link stays spent: %v", err)
	}
	if len(store.joins) != 0 {
		t.Errorf("joins %v", store.joins)
	}
}

func TestInviteRefusesBadInput(t *testing.T) {
	inv, _, mail := newInvitation(t)
	ctx := context.Background()
	for name, c := range map[string]struct {
		actor int
		email string
		roles []string
		want  error
	}{
		"bad email":     {8, "not-an-email", nil, ErrInvalidInvite},
		"bad role":      {8, "a@x.io", []string{strings.Repeat("x", maxRoleID+1)}, ErrInvalidInvite},
		"unscoped role": {8, "a@x.io", []string{"SUPER"}, ErrRoleNotPartnerScope},
		"self":          {7, "a@x.io", nil, ErrSelfAction},
		"unconfigured":  {0, "", nil, ErrInviteUnavailable},
	} {
		svc := inv
		if c.want == ErrInviteUnavailable {
			svc = &StaffInvitation{}
		}
		if err := svc.Invite(ctx, 11, c.actor, c.email, c.roles); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if mail.to != nil {
		t.Errorf("mail sent to %v", mail.to)
	}
}

func TestInviteWithoutVerifiedAccountSendsNoLink(t *testing.T) {
	inv, _, mail := newInvitation(t)
	for _, email := range []string{"new@x.io", "nobody@x.io"} {
		if err := inv.Invite(context.Background(), 11, 8, email, nil); err != nil {
			t.Fatal(err)
		}
		if mail.to[0] != email || strings.Contains(mail.body, "token=") {
			t.Errorf("%s: to %v body %q", email, mail.to, mail.body)
		}
	}
}

func TestInviteURLPreservesQueryAndRequiresHTTPS(t *testing.T) {
	inv, _, mail := newInvitation(t)
	inv.AcceptURL = "https://app.test/invite?lang=en"
	if err := inv.Invite(context.Background(), 11, 8, "a@x.io", nil); err != nil {
		t.Fatal(err)
	}
	_, invitation := inviteLink(t, mail.body)
	var payload staffInvite
	if err := json.Unmarshal([]byte(invitation), &payload); err != nil || payload.PartnerID != 11 || payload.ActorID != 8 || len(payload.Roles) != 0 {
		t.Fatalf("invitation %q", invitation)
	}
	link := strings.Fields(mail.body[strings.Index(mail.body, "https://app.test/invite?"):])[0]
	u, err := url.Parse(link)
	if err != nil || u.Query().Get("lang") != "en" {
		t.Fatalf("invite URL %q, err %v", link, err)
	}
	inv.AcceptURL = "http://app.test/invite"
	if err := inv.Invite(context.Background(), 11, 8, "a@x.io", nil); !errors.Is(err, ErrInviteUnavailable) {
		t.Errorf("HTTP invite URL: %v", err)
	}
}

func TestInviteRefusedAfterInviterLeft(t *testing.T) {
	inv, store, mail := newInvitation(t)
	ctx := context.Background()
	if err := inv.Invite(ctx, 11, 8, "a@x.io", nil); err != nil {
		t.Fatal(err)
	}
	delete(store.members, [2]int64{8, 11})
	token, invitation := inviteLink(t, mail.body)
	if err := inv.Accept(ctx, 7, token, invitation); !errors.Is(err, ErrInviteRefused) {
		t.Errorf("inviter left: %v", err)
	}
}
