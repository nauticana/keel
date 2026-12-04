package user

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"slices"

	"github.com/nauticana/keel/actiontoken"
	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/config"
	"github.com/nauticana/keel/data"
	"github.com/nauticana/keel/port"
)

const (
	actionStaffInvite = "partner_staff_invite"
	maxInviteRoles    = 10
	maxRoleID         = 30 // authorization_role.id
	maxInviteEmail    = 255
	maxInviteBytes    = 400 // serialized staffInvite: maxInviteRoles roles of maxRoleID
)

var (
	ErrInviteUnavailable = errors.New("user: staff invitations are not configured")
	ErrInvalidInvite     = errors.New("user: a valid email and at most 10 distinct roles are required")
	ErrInviteRefused     = errors.New("user: the invitation can no longer be accepted")
)

// StaffInvitation invites an account by email to join a partner with
// partner-scoped roles. A verified account receives a single-use link; any
// other address is told to register first, so the inviter learns nothing about
// which addresses have accounts. Accepting the link, signed in as the invited
// account, joins the partner and grants the roles in one transaction.
type StaffInvitation struct {
	Users     *LocalUserService
	Tokens    *actiontoken.Service
	Mail      MailSender
	AcceptURL string // the link; token and invitation are added as query parameters
	Brand     string // product name in subjects; empty is brand-less
}

func (i *StaffInvitation) Invite(ctx context.Context, partnerID int64, actorID int, email string, roles []string) error {
	if i == nil || i.Users == nil || i.Tokens == nil || i.Mail == nil || i.AcceptURL == "" {
		return ErrInviteUnavailable
	}
	acceptURL, err := url.Parse(i.AcceptURL)
	if err != nil || acceptURL.Scheme != "https" || acceptURL.Host == "" || acceptURL.User != nil {
		return ErrInviteUnavailable
	}
	if partnerID <= 0 || actorID <= 0 {
		return ErrNoMembership
	}
	qs := i.Users.queryService
	res, err := qs.Query(ctx, qStaffRoleCheck, partnerID, actorID, "")
	if err != nil {
		return fmt.Errorf("invite: check inviter: %w", err)
	}
	if len(res.Rows) == 0 || !common.AsBool(res.Rows[0][0]) {
		return ErrNoMembership
	}
	email = normalizeEmail(email)
	roles = slices.Compact(slices.Sorted(slices.Values(roles)))
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || len(email) > maxInviteEmail || len(roles) > maxInviteRoles ||
		slices.ContainsFunc(roles, func(r string) bool { return r == "" || len(r) > maxRoleID }) {
		return ErrInvalidInvite
	}
	if len(roles) > 0 {
		res, err := qs.Query(ctx, qPartnerScopedRoles, roles)
		if err != nil {
			return fmt.Errorf("invite: check roles: %w", err)
		}
		if len(res.Rows) == 0 || common.AsInt64(res.Rows[0][0]) != int64(len(roles)) {
			return ErrRoleNotPartnerScope
		}
	}
	res, err = qs.Query(ctx, qUserIDByEmail, email)
	if err != nil {
		return fmt.Errorf("invite: find account: %w", err)
	}
	if len(res.Rows) == 0 || res.Rows[0][1] == nil {
		return i.send(ctx, email, "You are invited",
			"You were invited to join a team. Create an account with this email address and verify it, then ask for a new invitation.\n")
	}
	userID := int(common.AsInt64(res.Rows[0][0]))
	if userID == actorID {
		return ErrSelfAction
	}
	invite := staffInvite{PartnerID: partnerID, ActorID: actorID, Roles: roles}
	payload, err := json.Marshal(invite)
	if err != nil || len(payload) > maxInviteBytes {
		return ErrInvalidInvite
	}
	invitation := string(payload)
	token, err := i.Tokens.Mint(ctx, port.UserRef{UserID: int64(userID), PartnerID: partnerID}, invite.binding(invitation), config.Config().StaffInviteTTL)
	if err != nil {
		return fmt.Errorf("invite: %w", err)
	}
	query := acceptURL.Query()
	query.Set("token", token)
	query.Set("invitation", invitation)
	acceptURL.RawQuery = query.Encode()
	link := acceptURL.String()
	return i.send(ctx, email, "You are invited",
		"You were invited to join a team. Sign in with this email address and open this link to accept:\n\n"+link+"\n\nIf you did not expect this, ignore this message.\n")
}

// Accept redeems an invitation for the signed-in userID. A replay returns the
// first outcome; a link for another account, an inviter who has left the
// partner, or a role no longer partner-scoped is ErrInviteRefused, and the
// link is spent.
func (i *StaffInvitation) Accept(ctx context.Context, userID int, token, invitation string) error {
	if i == nil || i.Users == nil || i.Tokens == nil {
		return ErrInviteUnavailable
	}
	if userID <= 0 || len(invitation) > maxInviteBytes {
		return actiontoken.ErrInvalid
	}
	var claim staffInvite
	if json.Unmarshal([]byte(invitation), &claim) != nil || claim.PartnerID <= 0 || claim.ActorID <= 0 || len(claim.Roles) > maxInviteRoles {
		return actiontoken.ErrInvalid
	}
	_, err := i.Tokens.Redeem(ctx, token, claim.binding(invitation), func(ctx context.Context, c actiontoken.Claim) ([]byte, error) {
		if c.User.UserID != int64(userID) {
			return nil, &actiontoken.Failure{Reason: "the invitation is for another account"}
		}
		err := data.InTx(ctx, i.Users.database, LocalUserQueries, func(tx port.TxQueryService) error {
			return i.join(ctx, tx, claim.PartnerID, claim.ActorID, userID, claim.Roles)
		})
		if errors.Is(err, ErrNoMembership) || errors.Is(err, ErrAlreadyMember) || errors.Is(err, ErrRoleNotPartnerScope) || errors.Is(err, ErrSelfAction) {
			return nil, &actiontoken.Failure{Reason: err.Error()}
		}
		return nil, err
	})
	if f, ok := errors.AsType[*actiontoken.Failure](err); ok {
		return fmt.Errorf("%w: %s", ErrInviteRefused, f.Reason)
	}
	return err
}

func (i *StaffInvitation) join(ctx context.Context, tx port.TxQueryService, partnerID int64, actorID, userID int, roles []string) error {
	res, err := tx.Query(ctx, qStaffRoleCheck, partnerID, actorID, "")
	if err != nil {
		return fmt.Errorf("check inviter: %w", err)
	}
	if len(res.Rows) == 0 || !common.AsBool(res.Rows[0][0]) {
		return ErrNoMembership
	}
	member, err := i.Users.lockMembership(ctx, tx, partnerID, userID)
	if err != nil {
		return err
	}
	if !member {
		if err := i.Users.JoinPartnerTx(ctx, tx, partnerID, userID, nil, nil); err != nil {
			return err
		}
	}
	for _, role := range roles {
		if err := i.Users.grantPartnerRoleTx(ctx, tx, partnerID, actorID, userID, role); err != nil {
			return err
		}
	}
	return nil
}

func (i *StaffInvitation) send(ctx context.Context, email, subject, body string) error {
	if i.Brand != "" {
		subject = i.Brand + ": " + subject
	}
	return i.Mail.SendEmail(ctx, subject, body, []string{email}, nil)
}
