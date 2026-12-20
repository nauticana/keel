package handler

import (
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/nauticana/keel/cache"
	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/config"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/user"
)

type SecurityHandler struct {
	AbstractHandler

	// Cache, when non-nil, gates /public/2fa/verify with a per-caller-IP
	// rate limit. Wire the keel-shipped CacheService (Valkey/Redis or
	// the NoOp fallback). When nil the per-IP cap is silently disabled —
	// existing single-tenant deployments continue to operate unchanged.
	Cache cache.CacheService
}

// rateLimitVerify2FA returns true when the caller IP has exceeded the
// per-window verify budget. Returns false (allow) when no Cache is
// wired so existing deployments without a cache backend keep working.
//
// A cache error also allows, but is logged rather than discarded. This layer is
// defence-in-depth against one IP spraying many accounts; the control that
// actually bounds brute force against a single account is the persisted attempt
// counter in LocalUserService.Verify2FA / VerifyBackupCode, which locks at
// MaxAttempts and is unaffected by a cache outage. Failing closed here would
// trade a bounded, still-backstopped abuse window for a total 2FA login outage
// every time the cache hiccups. Contrast rateLimitOTP, which fails closed
// because dispatch has no such backstop.
func (h *SecurityHandler) rateLimitVerify2FA(r *http.Request) bool {
	if h.Cache == nil {
		return false
	}
	key := "2fa_verify_ip:" + common.TrustedClientIP(r)
	count, err := h.Cache.IncrementWithTTL(r.Context(), key, config.Config().Verify2FAWindow)
	if err != nil {
		if h.Journal != nil {
			h.Journal.Error(fmt.Sprintf("2fa verify rate limit unavailable, allowing: %v", err))
		}
		return false
	}
	return count > int64(config.Config().Verify2FAPerIP)
}

// GetPublicRoutes returns public (unauthenticated) security routes for login-time 2FA verification.
func (h *SecurityHandler) GetPublicRoutes() map[string]func(w http.ResponseWriter, r *http.Request) {
	return map[string]func(w http.ResponseWriter, r *http.Request){
		common.PublicPrefix + "/2fa/verify":        h.Verify2FA,
		common.PublicPrefix + "/2fa/backup-verify": h.VerifyBackupCode,
	}
}

// GetAuthRoutes returns authenticated security routes (require JWT via SSO middleware).
func (h *SecurityHandler) GetAuthRoutes() map[string]func(w http.ResponseWriter, r *http.Request) {
	return map[string]func(w http.ResponseWriter, r *http.Request){
		common.RestPrefix + "/user/2fa/setup":             h.Setup2FA,
		common.RestPrefix + "/user/2fa/confirm":           h.Confirm2FA,
		common.RestPrefix + "/user/2fa/verify":            h.Verify2FA,
		common.RestPrefix + "/user/2fa/disable":           h.Disable2FA,
		common.RestPrefix + "/user/trusted-device/list":   h.ListTrustedDevices,
		common.RestPrefix + "/user/trusted-device/revoke": h.RevokeTrustedDevice,
		common.RestPrefix + "/user/sessions":              h.ListSessions,
		common.RestPrefix + "/user/sessions/revoke":       h.RevokeSession,
		common.RestPrefix + "/user/logout-everywhere":     h.LogoutEverywhere,
		common.RestPrefix + "/user/account":               h.DeleteAccount,
	}
}

// Setup2FA issues an authenticator secret that Confirm2FA activates. An
// account with an active authenticator must prove a current code of it; any
// other account proves recent authentication.
//
// POST /api/user/2fa/setup  RecentAuth
func (h *SecurityHandler) Setup2FA(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req RecentAuth
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	account, err := h.UserService.GetUserById(session.Id)
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	if account.TwoFactorEnabled {
		req = RecentAuth{TwoFactorCode: req.TwoFactorCode}
	}
	if !h.requireRecentAuth(w, r, session, req) {
		return
	}
	secret, qrURI, err := h.UserService.Setup2FA(session.Id)
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{"secret": secret, "qrUri": qrURI})
}

// Confirm2FA activates the secret Setup2FA issued and answers the new backup
// codes and an access token of the session, which passed a second factor and
// is the only one that survives.
//
// POST /api/user/2fa/confirm  { "code": "<code of the new secret>" }
func (h *SecurityHandler) Confirm2FA(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok || !h.RequireFields(w, map[string]string{"code": req.Code}) {
		return
	}
	backupCodes, err := h.UserService.Confirm2FA(session.Id, session.SessionID, req.Code)
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	if backupCodes == nil {
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "invalid 2FA code")
		return
	}
	session.TwoFactorEnabled = true
	resp, ok := h.secondFactorPassed(w, r, session)
	if !ok {
		return
	}
	resp["backupCodes"] = backupCodes
	common.WriteJSON(w, http.StatusOK, resp)
}

// secondFactorPassed records the second factor on the caller's session and
// returns the response carrying its new access token.
func (h *SecurityHandler) secondFactorPassed(w http.ResponseWriter, r *http.Request, session *model.UserSession) (map[string]any, bool) {
	err := h.UserService.MarkSecondFactor(session)
	token := ""
	if err == nil {
		token, err = h.UserService.CreateJWT(session)
	}
	if err != nil {
		h.WriteServiceError(w, r, err)
		return nil, false
	}
	return map[string]any{"valid": true, "token": token}, true
}

// Verify2FA is mounted at both /public/2fa/verify (login-time, loginToken
// present) and /api/user/2fa/verify (a signed-in session passing its second
// factor, answered with a new access token). The handler dispatches by the
// presence of LoginToken in the body.
func (h *SecurityHandler) Verify2FA(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}

	var req struct {
		Code        string `json:"code"`
		LoginToken  string `json:"loginToken"`
		TrustDevice bool   `json:"trustDevice"`
		DeviceName  string `json:"deviceName"`
		SessionLimit
	}
	if !h.ReadRequest(w, r, &req) {
		return
	}
	if req.Code == "" {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "code is required")
		return
	}
	maxAge, err := req.MaxAge()
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}

	// Per-IP cap on the unauthenticated login-time path (loginToken
	// present). Layered on top of the per-token attempts counter so an
	// attacker cycling through fresh login tokens (each new token resets
	// its own attempts row) cannot keep guessing 2FA codes from one IP.
	// The authenticated /api/user/2fa/verify path is JWT-gated and not
	// rate-limited here.
	if req.LoginToken != "" && h.rateLimitVerify2FA(r) {
		h.WriteError(w, http.StatusTooManyRequests, "Too Many Requests", "too many 2FA attempts, try again later")
		return
	}

	// Login-time verification (loginToken present)
	if req.LoginToken != "" {
		userID, method, err := h.UserService.ValidateLoginToken(req.LoginToken)
		if err != nil {
			h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "invalid or expired login token")
			return
		}
		if err := h.UserService.CheckSignInMethod(userID, method); err != nil {
			h.WriteServiceError(w, r, err)
			return
		}

		session, err := h.UserService.GetUserById(userID)
		if err != nil {
			h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to load session")
			return
		}
		// Without 2FA the login token came from a new-device step-up.
		valid := false
		if session.TwoFactorEnabled {
			valid, err = h.UserService.Verify2FA(userID, req.Code)
		} else {
			err = h.UserService.VerifyOTP(userID, user.OTPPurposeStepUp, req.Code)
			valid = err == nil
		}
		if !h.secondFactorValid(w, r, valid, err) {
			return
		}

		if session.TwoFactorEnabled {
			session.TwoFactorVerifiedAt = time.Now().Unix()
			if req.TrustDevice {
				if secret, err := h.UserService.RegisterTrustedDevice(userID, req.DeviceName); err == nil {
					DefaultTrustedDeviceCookie.Set(w, secret)
				}
			}
		}
		session.SignInMethod = method
		session.SessionMaxAge = maxAge

		menu, err := h.UserService.GetUserMenu(userID)
		if err != nil {
			h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to load menu")
			return
		}

		resp, err := h.SessionTokens(w, r, session)
		if err != nil {
			h.WriteServiceError(w, r, err)
			return
		}
		resp["valid"] = true
		resp["menu"] = menu
		common.WriteJSON(w, http.StatusOK, resp)
		return
	}

	session, ok := h.RequireSession(w, r)
	if !ok {
		return
	}
	valid, err := h.UserService.Verify2FA(session.Id, req.Code)
	if !h.secondFactorValid(w, r, valid, err) {
		return
	}
	if resp, ok := h.secondFactorPassed(w, r, session); ok {
		common.WriteJSON(w, http.StatusOK, resp)
	}
}

// secondFactorValid writes the refusal of a second-factor check: a replayed
// code and a locked account by their own code, anything else as a wrong code.
func (h *SecurityHandler) secondFactorValid(w http.ResponseWriter, r *http.Request, valid bool, err error) bool {
	switch {
	case errors.Is(err, user.ErrTwoFactorCodeUsed), errors.Is(err, user.ErrAccountUnavailable):
		h.WriteServiceError(w, r, err)
	case err != nil || !valid:
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "invalid 2FA code")
	default:
		return true
	}
	return false
}

// POST /public/2fa/backup-verify — single-use backup code path.
func (h *SecurityHandler) VerifyBackupCode(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}

	var req struct {
		Code       string `json:"code"`
		LoginToken string `json:"loginToken"`
		SessionLimit
	}
	if !h.ReadRequest(w, r, &req) {
		return
	}
	if req.Code == "" || req.LoginToken == "" {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "code and loginToken are required")
		return
	}
	maxAge, err := req.MaxAge()
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}

	userID, method, err := h.UserService.ValidateLoginToken(req.LoginToken)
	if err != nil {
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "invalid or expired login token")
		return
	}
	if err := h.UserService.CheckSignInMethod(userID, method); err != nil {
		h.WriteServiceError(w, r, err)
		return
	}

	valid, err := h.UserService.VerifyBackupCode(userID, req.Code)
	if !h.secondFactorValid(w, r, valid, err) {
		return
	}

	session, err := h.UserService.GetUserById(userID)
	if err != nil {
		h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to load session")
		return
	}
	session.SignInMethod = method
	session.SessionMaxAge = maxAge
	session.TwoFactorVerifiedAt = time.Now().Unix()

	menu, err := h.UserService.GetUserMenu(userID)
	if err != nil {
		h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to load menu")
		return
	}

	resp, err := h.SessionTokens(w, r, session)
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	resp["valid"] = true
	resp["menu"] = menu
	common.WriteJSON(w, http.StatusOK, resp)
}

// Disable2FA removes the caller's authenticator and backup codes; the
// caller's session is the only one that survives. It takes a current 2FA code
// and, as a second proof, the password or a re-authentication code.
//
// POST /api/user/2fa/disable  { "code": "<current TOTP>", "password" | "reauthCode" }
func (h *SecurityHandler) Disable2FA(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Code string `json:"code"`
		RecentAuth
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok || !h.RequireFields(w, map[string]string{"code": req.Code}) {
		return
	}
	req.TwoFactorCode = ""
	if !h.requireRecentAuth(w, r, session, req.RecentAuth) || !h.requireRecentAuth(w, r, session, RecentAuth{TwoFactorCode: req.Code}) {
		return
	}
	if err := h.UserService.Disable2FA(session.Id, session.SessionID); err != nil {
		h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to disable 2FA")
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]string{"message": "2FA disabled"})
}

// GET /api/user/trusted-device/list
func (h *SecurityHandler) ListTrustedDevices(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodGet) {
		return
	}
	userID, ok := h.RequireUser(w, r)
	if !ok {
		return
	}

	devices, err := h.UserService.GetTrustedDevices(userID)
	if err != nil {
		h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to list devices")
		return
	}

	common.WriteJSON(w, http.StatusOK, devices)
}

// RevokeTrustedDevice deactivates a single trusted-device row owned by
// the authenticated caller. Ownership is enforced at the handler boundary
// AND inside the service query (DELETE WHERE id=? AND user_id=?), so a
// stolen JWT for user A cannot revoke user B's devices even if the
// service layer is misused.
//
// POST /api/user/trusted-device/revoke  { "deviceId": <int64> }
func (h *SecurityHandler) RevokeTrustedDevice(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		DeviceID int64 `json:"deviceId"`
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	if req.DeviceID <= 0 {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "deviceId is required")
		return
	}

	// Defense-in-depth ownership check: confirm the device row belongs to
	// the authenticated user before issuing the revoke. The service query
	// already includes user_id in its WHERE clause, but we don't want to
	// rely on the service implementation alone.
	owns, err := h.userOwnsDevice(session.Id, req.DeviceID)
	if err != nil {
		h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to verify device")
		return
	}
	if !owns {
		// Same response shape as a successful revoke for an unknown device,
		// to avoid leaking which device IDs exist for other users.
		h.WriteError(w, http.StatusNotFound, "Not Found", "device not found")
		return
	}

	if err := h.UserService.RevokeTrustedDevice(session.Id, req.DeviceID); err != nil {
		h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to revoke device")
		return
	}

	common.WriteJSON(w, http.StatusOK, map[string]string{
		"message": "Device revoked",
	})
}

// userOwnsDevice scans the caller's trusted devices and reports whether
// the requested device id is one of them. Cheap because GetTrustedDevices
// returns only active rows and a typical user has < 10.
func (h *SecurityHandler) userOwnsDevice(userID int, deviceID int64) (bool, error) {
	devices, err := h.UserService.GetTrustedDevices(userID)
	if err != nil {
		return false, err
	}
	for _, d := range devices {
		if d.ID == deviceID {
			return true, nil
		}
	}
	return false, nil
}

// LogoutEverywhere revokes every active refresh token for the caller.
// Gated by requireRecentAuth so a stolen JWT cannot drop legitimate
// sessions on every other device the user owns.
//
// POST /api/user/logout-everywhere  RecentAuth
func (h *SecurityHandler) LogoutEverywhere(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req RecentAuth
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	if !h.requireRecentAuth(w, r, session, req) {
		return
	}
	if err := h.UserService.LogoutEverywhere(session.Id); err != nil {
		h.WriteError(w, http.StatusInternalServerError, "Internal Server Error", "failed to revoke sessions")
		return
	}
	common.WriteJSON(w, http.StatusOK, map[string]string{"message": "All sessions revoked"})
}

// DeleteAccount soft-deletes the caller's account: anonymizes user_account,
// revokes all tokens, drops trusted devices and social links. Gated by
// requireRecentAuth — account deletion is irreversible, so a stolen JWT
// alone must never be sufficient.
//
// DELETE /api/user/account  RecentAuth plus an optional "reason"
//
// A reason over user.MaxHistoryReason characters answers 400 and a refusal of
// UserService.CheckDeletable its registered status, both before the
// re-authentication proof is spent; a legal hold answers 409 without naming it.
func (h *SecurityHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	if !h.RequireMethod(w, r, http.MethodDelete) {
		return
	}
	var req struct {
		Reason string `json:"reason"`
		RecentAuth
	}
	session, ok := h.ReadAuthRequest(w, r, &req)
	if !ok {
		return
	}
	if utf8.RuneCountInString(req.Reason) > user.MaxHistoryReason {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", user.ErrReasonTooLong.Error())
		return
	}
	err := h.UserService.CheckDeletable(session.Id)
	if err == nil {
		if !h.requireRecentAuth(w, r, session, req.RecentAuth) {
			return
		}
		err = h.UserService.DeleteAccount(session.Id, req.Reason)
	}
	if err != nil {
		h.WriteServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
