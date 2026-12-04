package handler

import (
	"context"
	"net/http"

	"github.com/nauticana/keel/actiontoken"
	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/port"
	"github.com/nauticana/keel/user"
)

const (
	maxMembershipReason = 200
	maxRoleID           = 30 // authorization_role.id
)

func init() {
	RegisterErrorCode(user.ErrNoMembership, http.StatusNotFound, "no_membership")
	RegisterErrorCode(user.ErrRoleNotPartnerScope, http.StatusBadRequest, "role_not_partner_scoped")
	RegisterErrorCode(user.ErrNoRoleGrant, http.StatusNotFound, "no_role_grant")
	RegisterErrorCode(user.ErrInviteUnavailable, http.StatusNotImplemented, "invite_unavailable")
	RegisterErrorCode(user.ErrInvalidInvite, http.StatusBadRequest, "invalid_invite")
	RegisterErrorCode(user.ErrInviteRefused, http.StatusConflict, "invite_refused")
	RegisterErrorCode(actiontoken.ErrInvalid, http.StatusBadRequest, "invalid_action_token")
	RegisterErrorCode(actiontoken.ErrInFlight, http.StatusConflict, "action_in_flight")
}

// MembershipHandler manages a partner's members and their partner-scoped roles.
// The partner always comes from the caller's session.
type MembershipHandler struct {
	AbstractHandler
	DB          port.DatabaseRepository
	Invitations *user.StaffInvitation // optional; invite and accept_invite answer 501 without it
}

// Routes mounts the partner_user actions end, directory, staff, grant_role,
// revoke_role and invite under apiPrefix, each gated by the PARTNER_USER action
// of the same name, and accept_invite for any signed-in account.
func (h *MembershipHandler) Routes(apiPrefix string) map[string]func(http.ResponseWriter, *http.Request) {
	return map[string]func(http.ResponseWriter, *http.Request){
		TableActionPath(apiPrefix, "partner_user", "end"): WrapTableAction(
			h.DB, h.UserService, "PARTNER_USER", "END", "partner_user", h.End),
		TableActionPath(apiPrefix, "partner_user", "directory"): WrapTableAction(
			h.DB, h.UserService, "PARTNER_USER", "DIRECTORY", "partner_user", h.Directory),
		TableActionPath(apiPrefix, "partner_user", "staff"): WrapTableAction(
			h.DB, h.UserService, "PARTNER_USER", "STAFF", "partner_user", h.Staff),
		TableActionPath(apiPrefix, "partner_user", "grant_role"): WrapTableAction(
			h.DB, h.UserService, "PARTNER_USER", "GRANT_ROLE", "partner_user", h.GrantRole),
		TableActionPath(apiPrefix, "partner_user", "revoke_role"): WrapTableAction(
			h.DB, h.UserService, "PARTNER_USER", "REVOKE_ROLE", "partner_user", h.RevokeRole),
		TableActionPath(apiPrefix, "partner_user", "invite"): WrapTableAction(
			h.DB, h.UserService, "PARTNER_USER", "INVITE", "partner_user", h.Invite),
		TableActionPath(apiPrefix, "partner_user", "accept_invite"): h.AcceptInvite,
	}
}

// Staff: GET → the session partner's members with their partner-scoped roles.
func (h *MembershipHandler) Staff(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodGet) {
		return
	}
	partnerID, ok := h.RequirePartner(w, r)
	if !ok {
		return
	}
	staff, err := h.UserService.Staff(r.Context(), partnerID)
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, staff)
}

// GrantRole: POST {"userId", "roleId"} → 204.
func (h *MembershipHandler) GrantRole(w http.ResponseWriter, r *http.Request) {
	h.changeRole(w, r, h.UserService.GrantPartnerRole)
}

// RevokeRole: POST {"userId", "roleId"} → 204.
func (h *MembershipHandler) RevokeRole(w http.ResponseWriter, r *http.Request) {
	h.changeRole(w, r, h.UserService.RevokePartnerRole)
}

func (h *MembershipHandler) changeRole(w http.ResponseWriter, r *http.Request,
	change func(ctx context.Context, partnerID int64, actorID, userID int, roleID string) error) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		UserID int    `json:"userId"`
		RoleID string `json:"roleId"`
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	if session.PartnerId <= 0 {
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "No partner associated with session")
		return
	}
	if req.UserID <= 0 || req.RoleID == "" || len(req.RoleID) > maxRoleID {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "userId and roleId are required")
		return
	}
	if err := change(r.Context(), session.PartnerId, session.Id, req.UserID, req.RoleID); err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Invite: POST {"email", "roles"} → 202; the invitation is mailed.
func (h *MembershipHandler) Invite(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Email string   `json:"email"`
		Roles []string `json:"roles"`
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	if session.PartnerId <= 0 {
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "No partner associated with session")
		return
	}
	if err := h.Invitations.Invite(r.Context(), session.PartnerId, session.Id, req.Email, req.Roles); err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// AcceptInvite: POST {"token", "invitation"} from the invite link → 204.
func (h *MembershipHandler) AcceptInvite(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Token      string `json:"token"`
		Invitation string `json:"invitation"`
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	if err := h.Invitations.Accept(r.Context(), session.Id, req.Token, req.Invitation); err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Directory lists the current members of the session partner, ids and
// names only; ?q= filters by name.
func (h *MembershipHandler) Directory(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodGet) {
		return
	}
	partnerID, ok := h.RequirePartner(w, r)
	if !ok {
		return
	}
	members, err := h.UserService.Members(partnerID, r.URL.Query().Get("q"))
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, members)
}

// End ends a user's membership of the session partner and revokes the
// sessions that could reach it.
func (h *MembershipHandler) End(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		UserID int    `json:"userId"`
		Reason string `json:"reason"`
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	if session.PartnerId <= 0 {
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "No partner associated with session")
		return
	}
	if req.UserID <= 0 || len(req.Reason) > maxMembershipReason {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "userId is required and reason is at most 200 bytes")
		return
	}
	if err := h.UserService.EndMembership(r.Context(), session.PartnerId, session.Id, req.UserID, req.Reason); err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"ended": req.UserID})
}
