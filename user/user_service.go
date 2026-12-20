package user

import (
	"context"
	"github.com/nauticana/keel/model"
)

// TrustedDevice is a row in user_trusted_device exposed via the security
// API. The raw device secret is never returned — the DB stores only its
// SHA256, and the secret leaves the server exactly once (set as an
// HttpOnly cookie immediately after RegisterTrustedDevice).
type TrustedDevice struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	LastUsedAt string `json:"last_used_at"`
	CreatedAt  string `json:"created_at"`
}

type UserService interface {
	// Core auth
	AddUserHistory(id int, byId int, clientaddress, actionType string, status string, objectName string) error
	GetUserById(userId int) (*model.UserSession, error)
	GetUserByLogin(username string, password string) (*model.UserSession, error)
	GetUserByUsername(username string) (*model.UserSession, error)
	GetUserByEmail(email string) (*model.UserSession, error)
	// ListPartners returns the user's current partner memberships; the first is
	// the session partner.
	ListPartners(userID int) ([]model.PartnerMembership, error)
	IsMember(ctx context.Context, partnerID int64, userID int) (bool, error)
	SetPassword(userid int, password string) error
	GetUserMenu(userid int) ([]model.UserMenu, error)

	// GetPasswordPolicy returns the global policy loaded at construction.
	GetPasswordPolicy() model.PasswordPolicy

	// Self-service profile editing (session-scoped). UpdateProfile writes
	// name/locale immediately; email/phone change via verify-before-apply —
	// CreateContactChange returns a code bound to (user, new value) for the
	// caller to deliver, ConfirmContactChange validates and applies it.
	// channel is "email" or "phone".
	UpdateProfile(userID int, firstName, lastName, locale string) error
	CreateContactChange(userID int, channel, newValue string) (code int, err error)
	ConfirmContactChange(userID int, channel, newValue string, code int) error
	// CreateJWT signs the session after setting its SecondFactorRequired claim.
	CreateJWT(u *model.UserSession) (string, error)
	ParseJWT(tokenString string) (*model.UserSession, error)

	// VerifyPasswordByID checks a password against the hash stored
	// for userID. Used by handler.requireRecentAuth so phone-OTP /
	// social-login signups (whose session.Subject is "First Last"
	// rather than user_name) can re-authenticate via password
	// without going through the user_name-keyed GetUserByLogin path.
	// Increments the shared login_attempts counter on mismatch and
	// flips the account to self-locked once the policy ceiling is
	// crossed.
	VerifyPasswordByID(userID int, password string) (bool, error)

	// Refresh tokens
	// CreateRefreshToken starts the session's sign-in session from device and
	// sets session.SessionID. A positive session.SessionMaxAge ends it that
	// long after sign-in however often it is refreshed; zero renews without
	// limit. ErrSignInNetwork refuses an address the partner does not admit.
	CreateRefreshToken(session *model.UserSession, device SessionDevice) (string, error)
	// EffectivePolicies returns each policy type's value for a partner: its own
	// row when it has one, else the global row.
	EffectivePolicies(partnerID int64) (map[string]int, error)
	// CheckSignInMethod returns ErrSSORequired when the SSO_REQUIRED policy of
	// the user's partner, else the global one, does not admit method.
	CheckSignInMethod(userID int, method string) error
	// ExternalSignInMethod classifies a verified external sign-in as the
	// partner's own identity provider (SignInTenant) or not (SignInExternal).
	ExternalSignInMethod(partnerID int64, identity ExternalIdentity) (string, error)
	// EndMembership ends the user's membership of the partner, ends their role
	// assignments and revokes their tokens.
	EndMembership(ctx context.Context, partnerID int64, actorID, userID int, reason string) error
	// Account status changes by actorID, each recorded with its reason:
	// LockAccount and ExpireAccount stop an active account and revoke its
	// tokens; UnlockAccount restores a locked one, ActivateAccount an expired
	// or not yet activated one.
	LockAccount(actorID, userID int, reason string) error
	UnlockAccount(actorID, userID int, note string) error
	ExpireAccount(actorID, userID int, reason string) error
	ActivateAccount(actorID, userID int, note string) error
	// Members lists the partner's current members, ids and names only, for a
	// colleague picker; search filters by name.
	Members(partnerID int64, search string) ([]Member, error)
	// Staff lists the partner's current members with their partner-scoped
	// roles. GrantPartnerRole and RevokePartnerRole change one partner-scoped
	// role of a current member; actorID may not change their own roles, and
	// a revoke ends the member's sessions so the role stops at once.
	Staff(ctx context.Context, partnerID int64) ([]StaffMember, error)
	GrantPartnerRole(ctx context.Context, partnerID int64, actorID, userID int, roleID string) error
	RevokePartnerRole(ctx context.Context, partnerID int64, actorID, userID int, roleID string) error
	ValidateRefreshToken(token string, device SessionDevice) (*model.UserSession, error)
	// Sessions lists the user's live sign-in sessions; RevokeSession ends one
	// (ErrSessionNotFound when it is not the user's or already ended).
	Sessions(userID int) ([]ActiveSession, error)
	RevokeSession(userID int, sessionID int64) error
	// IsKnownDevice reports a prior sign-in from the device cookie's device.
	IsKnownDevice(userID int, deviceSecret string) (bool, error)
	// SendStepUpCode delivers the OTPPurposeStepUp code a new-device sign-in
	// presents; ErrStepUpUnavailable when no SignInNotifier is set.
	SendStepUpCode(userID int) error
	RevokeRefreshToken(token string) error
	// LogoutEverywhere revokes every active refresh token for a user — the
	// "log out of all devices" button. Also invoked automatically by
	// SetPassword / RevokeTrustedDevice as a
	// security-posture defense.
	LogoutEverywhere(userID int) error
	// RevokeAccessTokens rejects every access token (JWT) issued to the user
	// up to now; ParseJWT enforces it.
	RevokeAccessTokens(userID int) error

	// Device push tokens (P-2). Idempotent register on re-login, explicit
	// revoke on logout. ListActive is used by PushProvider implementations
	// to fan notifications out across a user's devices.
	RegisterDeviceToken(userID int, platform, token, appVersion, deviceModel string) error
	RevokeDeviceToken(userID int, token string) error
	ListActiveDeviceTokens(userID int) ([]model.DeviceToken, error)

	// SetSingleDevicePolicy flips the per-user single_device_session bit.
	// When on, a new refresh-token issue revokes all priors — the user ends
	// up signed in on exactly one device at a time. Consumer-owned
	SetSingleDevicePolicy(userID int, on bool) error

	// DeleteAccount soft-deletes: anonymizes the user_account row in place,
	// revokes access and refresh tokens, deletes trusted devices and social
	// links, and revokes the provider grants those links kept. Preserves
	// referential integrity for history/audit rows. Returns ErrReasonTooLong
	// for a reason over MaxHistoryReason characters and ErrLegalHold while the
	// user has an unreleased legal hold. Domain tables keyed on user_id are
	// erased through the erasure package.
	DeleteAccount(userID int, reason string) error
	// CheckDeletable returns the reason DeleteAccount would refuse the account
	// now (ErrLegalHold or an application's own), so a caller can ask before
	// spending a re-authentication proof.
	CheckDeletable(userID int) error

	// 2FA (TOTP). Setup2FA issues a secret that stays pending, an active one
	// still working, until Confirm2FA activates it on a current code and
	// returns new backup codes (none for a wrong code). Confirm2FA and
	// Disable2FA end every session but keepSession. Verify2FA returns
	// ErrTwoFactorCodeUsed for a replayed code and ErrAccountUnavailable once
	// failed attempts lock the account. Reset2FA is an administrator removing
	// another account's second factor.
	Setup2FA(userID int) (secret string, qrURI string, err error)
	Confirm2FA(userID int, keepSession int64, code string) (backupCodes []string, err error)
	Verify2FA(userID int, code string) (bool, error)
	Disable2FA(userID int, keepSession int64) error
	Reset2FA(actorID, userID int, reason string) error
	VerifyBackupCode(userID int, code string) (bool, error)
	// MarkSecondFactor records on the session, and in session.TwoFactorVerifiedAt,
	// that it passed a second factor; refreshes keep it.
	MarkSecondFactor(session *model.UserSession) error

	// Login token (short-lived, for 2FA flow)
	CreateLoginToken(userID int, signInMethod string) (string, error)
	ValidateLoginToken(token string) (userID int, signInMethod string, err error)

	// Trusted devices
	// RegisterTrustedDevice mints a random 32-byte secret, stores its hex
	// SHA256 against userID, and returns the raw secret for the caller to
	// place in an HttpOnly cookie. Callers MUST treat the returned string
	// as sensitive — it is the bearer credential for 2FA bypass.
	RegisterTrustedDevice(userID int, name string) (secret string, err error)
	// IsTrustedDevice hashes secret and looks for a matching active row.
	// secret is the raw cookie value; empty secret always returns false.
	IsTrustedDevice(userID int, secret string) (bool, error)
	GetTrustedDevices(userID int) ([]TrustedDevice, error)
	RevokeTrustedDevice(userID int, deviceID int64) error

	// OTP-based authentication
	GetUserByPhone(phone string) (*model.UserSession, error)
	GenerateOTP(userId int, purpose string) (string, error)
	VerifyOTP(userId int, purpose, code string) error
	IncrementOTPAttempts(userId int) error
	ClearOTP(userId int) error

	// External identities (social login). GetUserFromExternal signs in the
	// account linked by issuer and subject, or the account owning an email
	// Google or Apple verified; GetOrCreateUserFromSocial also creates an
	// account when none matches. LinkExternalIdentity links an identity to a
	// re-authenticated user. A non-nil session with an error from
	// GetOrCreateUserFromSocial means the account was created but consent
	// recording failed.
	// MarkEmailVerified records that the user proved control of user_email.
	MarkEmailVerified(userID int, method string) error
	GetUserFromExternal(identity ExternalIdentity) (*model.UserSession, error)
	GetOrCreateUserFromSocial(identity ExternalIdentity, signupConsent *SignupConsent) (session *model.UserSession, created bool, err error)
	LinkExternalIdentity(userID int, identity ExternalIdentity) error

	// Phone as first-class. Raw phone is normalized to E.164 using
	// defaultRegion (e.g. "CA", "US") as a hint for local-format input.
	// The optional `email` parameter records a user-supplied email
	// alongside the phone — empty means phone-only signup; a collision
	// on user_email silently drops the secondary email so the signup
	// still goes through. Same consent semantics as the other
	// GetOrCreate* methods.
	GetOrCreateUserByPhone(phone, defaultRegion, email string, signupConsent *SignupConsent) (session *model.UserSession, created bool, err error)

	// NormalizePhone converts a raw user-entered phone into E.164. Exposed
	// on the port so handlers can normalize before lookup paths that don't
	// create users (e.g. OTP send on "login" purpose).
	NormalizePhone(input, defaultRegion string) (string, error)

	// Email as first-class — twin of GetOrCreateUserByPhone for the
	// email-OTP authentication flow. The email is lowercased + trimmed
	// before lookup or insert. The optional `phone` parameter records
	// a user-supplied phone alongside the email (unverified — phone
	// verification belongs in a later flow); empty phone means email-
	// only signup. Same consent semantics as the other GetOrCreate*
	// methods. Returns (session, created, err) — created is true when
	// a new user_account row was inserted.
	GetOrCreateUserByEmail(email, phone string, signupConsent *SignupConsent) (session *model.UserSession, created bool, err error)
}
