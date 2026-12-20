package user

import (
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/nauticana/keel/cache"
	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/config"
	"github.com/nauticana/keel/data"
	"github.com/nauticana/keel/domain"
	"github.com/nauticana/keel/guard"
	"github.com/nauticana/keel/logger"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/pgsql"
	"github.com/nauticana/keel/port"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nyaruka/phonenumbers/v2"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

// Sentinel errors signalling a unique-index violation on user_account.
// Callers can use errors.Is(err, ErrDuplicateEmail) etc. to detect a
// collision and route the user to a "an account with this contact already
// exists — sign in instead?" flow rather than retrying the create.
var (
	ErrDuplicateEmail      = errors.New("user_account.user_email already exists")
	ErrDuplicatePhone      = errors.New("user_account.phone already exists")
	ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")
	ErrAccessTokenRevoked  = errors.New("access token revoked")
	ErrLegalHold           = errors.New("user: account is under legal hold")
	ErrReasonTooLong       = fmt.Errorf("user: reason exceeds %d characters", MaxHistoryReason)
	ErrNoMembership        = errors.New("user: no current membership of the partner")
	ErrSSORequired         = errors.New("user: single sign-on is required")
	ErrSignInNetwork       = errors.New("user: sign-in is not allowed from this network")
	ErrSessionNotFound     = errors.New("user: no such active session")
	ErrStepUpUnavailable   = errors.New("user: no way to deliver a sign-in code")
	ErrAccountState        = errors.New("user: the account's status does not allow this")
	ErrSelfAction          = errors.New("user: an administrator cannot act on their own account")
	ErrRoleNotPartnerScope = errors.New("user: the role is not a partner-scoped role")
	ErrNoRoleGrant         = errors.New("user: the member does not hold the role")
	ErrTwoFactorCodeUsed   = errors.New("user: the 2FA code was already used")
	ErrTwoFactorNotSetUp   = errors.New("user: no authenticator is set up")
)

// classifyUniqueViolation maps a pgx unique-index error from user_account
// onto one of the sentinel duplicate errors. Returns the original error
// unchanged when it is not a unique violation or not on a tracked index.
//
// Deliberately drops pgErr.Detail — pgx's Detail message includes the
// conflicting value (e.g. "Key (user_email)=(foo@bar.com) already exists.")
// which would leak PII into error logs and 4xx response bodies. Callers
// that need the underlying value should look it up themselves.
func classifyUniqueViolation(err error) error {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || pgErr.Code != "23505" {
		return err
	}
	switch pgErr.ConstraintName {
	case "user_account_email_uq":
		return ErrDuplicateEmail
	case "user_account_phone_uq":
		return ErrDuplicatePhone
	}
	return err
}

const (
	UserStatusActive     = "A"
	UserStatusSelfLocked = "X"
	UserStatusExpired    = "E"
	UserStatusAdminLock  = "S"
	UserStatusInitial    = "I"
	UserStatusDeleted    = "D"

	// Sign-in methods checked against the SSO_REQUIRED policy.
	SignInPassword = "P"
	SignInOTP      = "O"
	SignInExternal = "E" // an identity provider not proven to be the partner's
	SignInTenant   = "T" // the partner's own identity provider

	// OTPPurposeReauth binds a one-time code to re-authenticating a signed-in user.
	OTPPurposeReauth = "reauth"
	// OTPPurposeStepUp binds a one-time code to a sign-in from a new device.
	OTPPurposeStepUp = "stepup"

	// SSO_REQUIRED values.
	SSOAnyIdentity     = 1 // any external identity
	SSOPartnerIdentity = 2 // the partner's own identity provider only

	PolicySSORequired     = "SSO_REQUIRED"
	PolicySessionMaxHours = "SESSION_MAX_HOURS" // 0 is unlimited
	PolicySSOJITCreate    = "SSO_JIT_CREATE"    // 1 creates the account at first tenant sign-in

	UserActivityCreate         = "C"
	UserActivityLogin          = "L"
	UserActivityFailed         = "F"
	UserActivityLogout         = "O"
	UserActivityLock           = "X"
	UserActivityUnlock         = "U"
	UserActivityPasswd         = "P"
	UserActivityDelete         = "D"
	UserActivityProfile        = "M"
	UserActivityContact        = "N"
	UserActivityMembershipEnd  = "E"
	UserActivityExpire         = "T"
	UserActivityActivate       = "V"
	UserActivityTwoFactorReset = "R"

	MaxHistoryReason = 80 // user_account_history.object_name width

	// EncryptionCost is the bcrypt work factor for password hashes.
	// Bumped from 10 → 12 in v0.4.1 to track OWASP 2024 guidance.
	// Existing 10-cost hashes continue to verify; on the next
	// successful login keel upgrades them to the new cost via
	// SetPassword in any flow that re-hashes.
	EncryptionCost = 12

	qUserAccountPolicy  = "user_account_policy"
	qEffectivePolicies  = "effective_policies"
	qUserPolicies       = "user_policies"
	qUserMenu           = "user_menu"
	qUserByLogin        = "user_by_login"
	qUserByLoginEmail   = "user_by_login_email"
	qUserById           = "user_by_id"
	qPartnerUserByid    = "partner_user_by_id"
	qPartnerUserByEmail = "partner_user_by_email"
	qListPartners       = "list_partners"
	qSetPassword        = "set_password"
	qSetLoginAttempt    = "set_login_attempt"
	qBumpLoginAttempt   = "bump_login_attempt"
	qSetLastLogin       = "set_last_login"
	qAddUserActivity    = "add_user_activity"
	qSetLockStatus      = "set_lock_status"

	qCurrentMembershipStart = "current_membership_start"

	// 2FA queries
	qGet2FASecret         = "get_2fa_secret"
	qSet2FALastStep       = "set_2fa_last_step"
	qSet2FAPending        = "set_2fa_pending"
	qActivate2FA          = "activate_2fa"
	qRevokeOtherSessions  = "revoke_other_sessions"
	qMarkSecondFactor     = "mark_second_factor"
	qSecondFactorRequired = "second_factor_required"
	qDisable2FA           = "disable_2fa"
	qConsumeBackupCode    = "consume_backup_code"

	// Login token queries
	qInsertLoginToken       = "insert_login_token"
	qGetLoginToken          = "get_login_token"
	qDeleteLoginToken       = "delete_login_token"
	qExpireLoginToken       = "expire_login_token"
	qIncrementLoginAttempts = "increment_login_attempts"

	// Login-token brute-force ceiling. After MaxLoginTokenAttempts wrong
	// confirmations against a user's pending token, the row is marked
	// expired and the user must re-initiate the login flow.
	MaxLoginTokenAttempts = 5

	// Refresh token queries
	qInsertRefreshToken          = "insert_refresh_token"
	qGetRefreshToken             = "get_refresh_token"
	qEndMembership               = "end_membership"
	qMembers                     = "members"
	qEndPermissions              = "end_permissions"
	qStaff                       = "staff"
	qLockStaffMembership         = "lock_staff_membership"
	qStaffRoleCheck              = "staff_role_check"
	qPartnerScopedRoles          = "partner_scoped_roles"
	qGrantStaffRole              = "grant_staff_role"
	qRevokeStaffRole             = "revoke_staff_role"
	qRevokeRefreshToken          = "revoke_refresh_token"
	qRevokeAllRefreshTokensForID = "revoke_all_refresh_tokens_for_user"
	qLiveSessions                = "live_sessions"
	qRevokeSession               = "revoke_session"
	qRevokeSessionsOverCap       = "revoke_sessions_over_cap"
	qDeviceSeen                  = "device_seen"
	qSignInNetworks              = "signin_networks"

	// Trusted device queries
	qInsertTrustedDevice  = "insert_trusted_device"
	qGetTrustedDevices    = "get_trusted_devices"
	qRevokeTrustedDevice  = "revoke_trusted_device"
	qUpdateDeviceLastSeen = "update_device_last_seen"

	// OTP queries
	qUserByPhone                     = "user_by_phone"
	qUserByExternalIdentity          = "user_by_external_identity"
	qCreateSocialUser                = "create_social_user"
	qLinkExternalIdentity            = "link_external_identity"
	qUserIDByEmail                   = "user_id_by_email"
	qMarkEmailVerified               = "mark_email_verified"
	qAnonymizeUserAccount            = "anonymize_user_account"
	qDeleteExternalIdentities        = "delete_external_identities_for_user"
	qIdentityGrantsForUser           = "identity_grants_for_user"
	qStoreIdentityGrant              = "store_identity_grant"
	qDeleteTrustedDevices            = "delete_trusted_devices_for_user"
	qLockUserAccount                 = "lock_user_account"
	qActiveLegalHold                 = "active_legal_hold"
	qDeleteUserNotifications         = "delete_user_notifications"
	qTokensValidAfter                = "tokens_valid_after"
	qRevokeAccessTokens              = "revoke_access_tokens"
	qSetAccountStatus                = "set_account_status"
	qUpdateTenantMember              = "update_tenant_member"
	qSetSingleDevicePolicy           = "set_single_device_policy"
	qRevokePriorOnSingleDevicePolicy = "revoke_prior_on_single_device_policy"

	// Device-token queries (P-2)
	qInsertDeviceToken             = "insert_device_token"
	qDeactivateDeviceToken         = "deactivate_device_token"
	qGetActiveDeviceTokensForUser  = "get_active_device_tokens_for_user"
	qDeactivateDeviceTokensForUser = "deactivate_device_tokens_for_user"
	qGenerateOTP                   = "generate_otp"
	qVerifyOTP                     = "verify_otp"
	qIncrementOTP                  = "increment_otp_attempts"
	qClaimOTPAttempt               = "claim_otp_attempt"
	qClearOTP                      = "clear_otp"
	qConsumeOTPByID                = "consume_otp_by_id"
	qUpdateProfile                 = "update_profile"
	qSetUserEmail                  = "set_user_email"
	qSetUserPhone                  = "set_user_phone"
	qAddContactChange              = "add_contact_change"
	qGetContactChange              = "get_contact_change"
	qBumpContactChange             = "bump_contact_change"
	qExpireContactChange           = "expire_contact_change"
	qConfirmContactChange          = "confirm_contact_change"
)

// sessionPartnerJoin binds p.partner_id to the user's earliest current
// membership, or NULL; ListPartners returns the same partner first.
const sessionPartnerJoin = `  LEFT JOIN LATERAL (
        SELECT pu.partner_id
          FROM partner_user pu
         WHERE pu.user_id = U.id
           AND pu.begda <= CURRENT_TIMESTAMP
           AND (pu.endda IS NULL OR pu.endda > CURRENT_TIMESTAMP)
         ORDER BY pu.begda, pu.partner_id
         LIMIT 1) p ON TRUE`

var LocalUserQueries = map[string]string{
	qUserAccountPolicy: "SELECT policy_type, policy_value FROM user_account_policy WHERE partner_id IS NULL",
	// qEffectivePolicies for a user's current partner.
	qUserPolicies: `
SELECT DISTINCT ON (policy_type) policy_type, policy_value
  FROM user_account_policy
 WHERE partner_id IS NULL
    OR partner_id = (SELECT pu.partner_id FROM partner_user pu
                      WHERE pu.user_id = ?
                        AND pu.begda <= CURRENT_TIMESTAMP
                        AND (pu.endda IS NULL OR pu.endda > CURRENT_TIMESTAMP)
                      ORDER BY pu.begda, pu.partner_id
                      LIMIT 1)
 ORDER BY policy_type, partner_id NULLS LAST
`,
	// One row per policy type: the partner's row when it has one, else the global row.
	qEffectivePolicies: `
SELECT DISTINCT ON (policy_type) policy_type, policy_value
  FROM user_account_policy
 WHERE partner_id = ? OR partner_id IS NULL
 ORDER BY policy_type, partner_id NULLS LAST
`,
	qUpdateProfile: "UPDATE user_account SET first_name = ?, last_name = ?, locale = ? WHERE id = ?",
	qSetUserEmail:  "UPDATE user_account SET user_email = ?, email_verified_at = CURRENT_TIMESTAMP, email_verification_method = 'C' WHERE id = ?",
	qSetUserPhone:  "UPDATE user_account SET phone = ? WHERE id = ?",
	// Contact-change codes reuse user_registration (the pending-confirmation
	// table), bound to both the new value (user_email PK) and the user_id, so
	// a code is valid only for the exact account + address it was minted for.
	qAddContactChange:     "INSERT INTO user_registration (user_email, confirmation, payload, user_id) VALUES (?, ?, ?, ?)",
	qGetContactChange:     "SELECT confirmation, payload, attempts FROM user_registration WHERE user_email = ? AND user_id = ? AND status = 'P' AND created_at > ? ORDER BY created_at DESC LIMIT 1",
	qBumpContactChange:    "UPDATE user_registration SET attempts = attempts + 1 WHERE user_email = ? AND user_id = ? AND status = 'P'",
	qExpireContactChange:  "UPDATE user_registration SET status = 'X' WHERE user_email = ? AND user_id = ? AND status = 'P'",
	qConfirmContactChange: "UPDATE user_registration SET confirmed_at = CURRENT_TIMESTAMP, status = 'C' WHERE user_email = ? AND user_id = ? AND status = 'P'",

	qUserMenu: `
SELECT DISTINCT
       u.user_id,
       p.menu_id,
       p.item_id AS page_id,
       p.caption AS page_caption,
       p.rest_uri,
       m.caption AS menu_caption,
       m.display_order AS menu_order,
       p.display_order AS page_order,
       m.icon AS menu_icon,
       p.icon AS page_icon
  FROM authorization_role_permission t, user_permission u, application_menu_item p, application_menu m
 WHERE t.role_id = u.role_id
   AND t.authorization_object_id = 'PAGE'
   AND t.action = 'ACCESS'
   AND t.low_limit IN (p.item_id, '*')
   AND m.id = p.menu_id
   AND u.user_id = ?
 ORDER BY m.display_order, p.display_order
`,

	qUserByLogin: `
SELECT id, user_name, first_name, last_name, user_email, status, passdate, passtext, login_attempts, last_login_attempt, lock_time, phone
  FROM user_account
 WHERE user_name = ?
`,

	qUserByLoginEmail: `
SELECT id, user_name, first_name, last_name, user_email, status, passdate, passtext, login_attempts, last_login_attempt, lock_time, phone
  FROM user_account
 WHERE user_email = ?
`,

	qUserById: `
SELECT id, user_name, first_name, last_name, user_email, status, passdate, passtext, login_attempts, last_login_attempt, lock_time, phone,
       twofa_enabled
  FROM user_account
 WHERE id = ?
`,

	qPartnerUserByid: `
SELECT U.id, U.first_name, U.last_name, U.user_email, U.status, U.passdate, U.passtext, U.login_attempts, U.last_login_attempt, U.lock_time, p.partner_id
  FROM user_account U
` + sessionPartnerJoin + `
 WHERE U.id = ?
`,

	qPartnerUserByEmail: `
SELECT U.id, U.first_name, U.last_name, U.user_email, U.status, U.passdate, U.passtext, U.login_attempts, U.last_login_attempt, U.lock_time, p.partner_id, U.phone
  FROM user_account U
` + sessionPartnerJoin + `
 WHERE U.user_email = ?
`,

	qCurrentMembershipStart: `
SELECT begda FROM partner_user
 WHERE partner_id = ? AND user_id = ?
   AND begda <= CURRENT_TIMESTAMP AND (endda IS NULL OR endda > CURRENT_TIMESTAMP)
`,
	qListPartners: `
SELECT partner_id, begda, endda
  FROM partner_user
 WHERE user_id = ?
   AND begda <= CURRENT_TIMESTAMP
   AND (endda IS NULL OR endda > CURRENT_TIMESTAMP)
 ORDER BY begda, partner_id
`,

	qSetPassword: `
UPDATE user_account
   SET passdate = ?,
       passtext = ?,
       login_attempts = 0,
       lock_time = NULL,
       status = 'A'
 WHERE id = ?
`,

	qSetLoginAttempt: `
UPDATE user_account
   SET login_attempts = ?,
       last_login_attempt = ?
 WHERE id = ?
`,

	// Atomic counter bump used by every brute-force-protected verify
	// path (password, 2FA, backup-code, OTP). Returning the
	// post-increment value lets the caller decide whether the
	// account just crossed MaxAttempts and should be self-locked,
	// without a read-then-write race window between two concurrent
	// failed attempts (MAJOR 8).
	qBumpLoginAttempt: `
UPDATE user_account
   SET login_attempts = login_attempts + 1,
       last_login_attempt = ?
 WHERE id = ?
RETURNING login_attempts
`,

	qSetLastLogin: `
UPDATE user_account
   SET last_login_attempt = ?,
       login_attempts = 0,
       lock_time = NULL,
       status = 'A'
 WHERE id = ?
`,

	qAddUserActivity: `
INSERT INTO user_account_history (user_id, action_time, action_type, status, object_name, client_address, actor_id)
VALUES (?,?,?,?,?,?,?)
`,

	qSetAccountStatus: `
UPDATE user_account
   SET status = ?, login_attempts = 0,
       lock_time = CASE WHEN ? THEN NULL ELSE CURRENT_TIMESTAMP END
 WHERE id = ? AND status IN (?, ?)
RETURNING id
`,

	qSetLockStatus: `
UPDATE user_account
   SET status = ?, lock_time = ?
 WHERE id = ?
`,

	// qGet2FASecret returns both 2FA columns and the lockout-status
	// columns Verify2FA / VerifyBackupCode need to gate the verify
	// path. Returning everything in one round-trip cuts the per-call
	// DB cost from 2 queries to 1 (v0.4.4 perf). Column order:
	//   0 twofa_secret
	//   1 twofa_enabled
	//   2 twofa_backup_codes
	//   3 user_email
	//   4 status
	//   5 login_attempts
	//   6 last_login_attempt
	qGet2FASecret: `
SELECT twofa_secret, twofa_enabled, twofa_backup_codes, COALESCE(NULLIF(user_email, ''), phone, user_name),
       status, login_attempts, last_login_attempt, twofa_last_step, twofa_pending_secret
  FROM user_account
 WHERE id = ?
`,

	qSet2FALastStep: `
UPDATE user_account SET twofa_last_step = ? WHERE id = ? AND twofa_last_step < ? RETURNING id
`,

	qSet2FAPending: `UPDATE user_account SET twofa_pending_secret = ? WHERE id = ? RETURNING id`,

	// Activates the pending secret only while it is still the one confirmed.
	qActivate2FA: `
UPDATE user_account
   SET twofa_enabled = TRUE,
       twofa_method = 'T',
       twofa_secret = twofa_pending_secret,
       twofa_pending_secret = NULL,
       twofa_backup_codes = ?,
       twofa_last_step = ?,
       twofa_enabled_at = CURRENT_TIMESTAMP
 WHERE id = ? AND twofa_pending_secret = ?
RETURNING id
`,

	qRevokeOtherSessions: `
UPDATE user_refresh_token SET revoked_at = CURRENT_TIMESTAMP
 WHERE user_id = ? AND session_id <> ? AND revoked_at IS NULL
`,

	qMarkSecondFactor: `
UPDATE user_refresh_token SET second_factor_at = CURRENT_TIMESTAMP
 WHERE user_id = ? AND session_id = ? AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
RETURNING CAST(EXTRACT(EPOCH FROM second_factor_at) AS BIGINT)
`,

	qSecondFactorRequired: `
SELECT 1
  FROM user_permission p
  JOIN authorization_role r ON r.id = p.role_id
 WHERE p.user_id = ? AND r.requires_second_factor
   AND p.begda <= CURRENT_TIMESTAMP AND (p.endda IS NULL OR p.endda >= CURRENT_TIMESTAMP)
 LIMIT 1
`,

	qDisable2FA: `
UPDATE user_account
   SET twofa_enabled = FALSE,
       twofa_method = NULL,
       twofa_secret = NULL,
       twofa_pending_secret = NULL,
       twofa_backup_codes = NULL,
       twofa_last_step = 0,
       twofa_enabled_at = NULL
 WHERE id = ?
RETURNING status
`,

	// Conditional consume: writes the new backup-codes string ONLY if the
	// column still holds the pre-consume value. The caller treats a
	// zero-row UPDATE result as "another verifier consumed first" and
	// reports failure, eliminating the race where two parallel verifies
	// would both succeed on the same code.
	qConsumeBackupCode: `
UPDATE user_account
   SET twofa_secret = ?,
       twofa_backup_codes = ?
 WHERE id = ?
   AND twofa_backup_codes = ?
RETURNING id
`,

	qDeleteUserNotifications: `DELETE FROM user_notification WHERE user_id = ?`,

	qInsertLoginToken: `
INSERT INTO user_registration (user_email, confirmation, payload, status, user_id, attempts)
VALUES (?, ?, ?, 'P', ?, 0)
`,

	// Lookup is bound to user_id so two pending LOGIN tokens with the same
	// 8-digit confirmation cannot collide across users. Caller obtains
	// user_id by parsing the token string ("<user_id>-<confirmation>").
	qGetLoginToken: `
SELECT user_email, attempts, payload FROM user_registration
 WHERE user_id = ?
   AND confirmation = ?
   AND payload LIKE 'LOGIN%'
   AND status = 'P'
   AND created_at > CURRENT_TIMESTAMP - INTERVAL '5 minutes'
`,

	// Used after MaxAttempts is exceeded — destroys the row so subsequent
	// /verify calls return "expired" rather than continuing to leak the
	// presence of an active token.
	qExpireLoginToken: `
UPDATE user_registration
   SET status = 'X'
 WHERE user_id = ?
   AND payload LIKE 'LOGIN%'
`,

	// Atomic-bump variant of qIncrementLoginAttempts: returns the
	// post-increment attempts value when a pending row exists, or
	// zero rows when no row matches. Lets ValidateLoginToken
	// distinguish "real victim with a live token" from "attacker
	// guessing against a user_id that never started a login flow"
	// in a single round-trip — and avoids the read-then-write race
	// the previous read+UPDATE pattern carried (MAJOR 9).
	qIncrementLoginAttempts: `
UPDATE user_registration
   SET attempts = attempts + 1
 WHERE user_id = ?
   AND payload LIKE 'LOGIN%'
   AND status = 'P'
RETURNING attempts
`,

	qDeleteLoginToken: `
DELETE FROM user_registration
 WHERE user_id = ?
   AND payload LIKE 'LOGIN%'
`,

	qInsertRefreshToken: `
INSERT INTO user_refresh_token (id, user_id, token_hash, expires_at, session_started_at, sign_in_method, session_max_seconds,
                                session_id, user_agent, client_ip, device_hash, second_factor_at)
VALUES (nextval('user_refresh_token_seq'), ?, ?, ?, COALESCE(CAST(? AS TIMESTAMP), CURRENT_TIMESTAMP), ?, ?, ?, ?, ?, ?, TO_TIMESTAMP(NULLIF(CAST(? AS BIGINT), 0)))
`,
	// A session has one live token; created_at of that token is its last refresh.
	qLiveSessions: `
SELECT session_id, user_agent, client_ip, sign_in_method, session_started_at, created_at
  FROM user_refresh_token
 WHERE user_id = ? AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
 ORDER BY created_at DESC
`,
	qRevokeSession: `
UPDATE user_refresh_token SET revoked_at = CURRENT_TIMESTAMP
 WHERE user_id = ? AND session_id = ? AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
RETURNING id
`,
	qRevokeSessionsOverCap: `
UPDATE user_refresh_token SET revoked_at = CURRENT_TIMESTAMP
 WHERE user_id = ? AND revoked_at IS NULL
   AND session_id IN (SELECT session_id FROM user_refresh_token
                       WHERE user_id = ? AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                       ORDER BY session_started_at DESC, session_id DESC
                       OFFSET ?)
`,
	qDeviceSeen: `
SELECT EXISTS (SELECT 1 FROM user_refresh_token WHERE user_id = ?),
       EXISTS (SELECT 1 FROM user_refresh_token WHERE user_id = ? AND device_hash = ?)
`,
	// The networks of the user's session partner, resolved like sessionPartnerJoin.
	qSignInNetworks: `
SELECT n.cidr FROM partner_signin_network n
 WHERE n.partner_id = (SELECT pu.partner_id FROM partner_user pu
                        WHERE pu.user_id = ?
                          AND pu.begda <= CURRENT_TIMESTAMP
                          AND (pu.endda IS NULL OR pu.endda > CURRENT_TIMESTAMP)
                        ORDER BY pu.begda, pu.partner_id
                        LIMIT 1)
`,
	qMembers: `
SELECT u.id, TRIM(CONCAT_WS(' ', u.first_name, u.last_name)) AS name
  FROM partner_user p
  JOIN user_account u ON u.id = p.user_id
 WHERE p.partner_id = ?
   AND p.begda <= CURRENT_TIMESTAMP
   AND (p.endda IS NULL OR p.endda > CURRENT_TIMESTAMP)
   AND u.status <> '` + UserStatusDeleted + `'
   AND LOWER(CONCAT_WS(' ', u.first_name, u.last_name)) LIKE ? ESCAPE '!'
 ORDER BY name, u.id
 LIMIT ?
`,
	qEndMembership: `
WITH changed AS (
UPDATE partner_user SET endda = CURRENT_TIMESTAMP
 WHERE user_id = ? AND partner_id = ?
   AND begda <= CURRENT_TIMESTAMP AND (endda IS NULL OR endda > CURRENT_TIMESTAMP)
 RETURNING *
)
SELECT CONCAT_WS('/', c.partner_id, c.user_id, c.begda),
       CAST(TO_JSONB(o) AS TEXT), CAST(TO_JSONB(c) AS TEXT)
  FROM changed c JOIN partner_user o
    ON o.partner_id = c.partner_id AND o.user_id = c.user_id AND o.begda = c.begda
`,
	qEndPermissions: `
WITH changed AS (
UPDATE user_permission SET endda = CURRENT_TIMESTAMP
 WHERE user_id = ? AND (endda IS NULL OR endda > CURRENT_TIMESTAMP)
 RETURNING *
)
SELECT CONCAT_WS('/', c.user_id, c.role_id, c.begda),
       CAST(TO_JSONB(o) AS TEXT), CAST(TO_JSONB(c) AS TEXT)
  FROM changed c JOIN user_permission o
    ON o.user_id = c.user_id AND o.role_id = c.role_id AND o.begda = c.begda
`,
	qStaff: `
SELECT u.id, TRIM(CONCAT_WS(' ', u.first_name, u.last_name)), COALESCE(u.user_email, ''),
       CAST(COALESCE(JSON_AGG(r.id ORDER BY r.id) FILTER (WHERE r.id IS NOT NULL), CAST('[]' AS JSON)) AS TEXT)
  FROM partner_user p
  JOIN user_account u ON u.id = p.user_id
  LEFT JOIN user_permission g ON g.user_id = u.id AND g.begda <= CURRENT_TIMESTAMP
                               AND (g.endda IS NULL OR g.endda >= CURRENT_TIMESTAMP)
  LEFT JOIN authorization_role r ON r.id = g.role_id AND r.partner_scoped = TRUE
 WHERE p.partner_id = ?
   AND p.begda <= CURRENT_TIMESTAMP
   AND (p.endda IS NULL OR p.endda > CURRENT_TIMESTAMP)
   AND u.status <> '` + UserStatusDeleted + `'
 GROUP BY u.id, u.first_name, u.last_name, u.user_email
 ORDER BY 2, 1
 LIMIT ?
`,
	qStaffRoleCheck: `
SELECT EXISTS (SELECT 1 FROM partner_user
                WHERE partner_id = ? AND user_id = ?
                  AND begda <= CURRENT_TIMESTAMP AND (endda IS NULL OR endda > CURRENT_TIMESTAMP)),
       EXISTS (SELECT 1 FROM authorization_role WHERE id = ? AND partner_scoped = TRUE)
`,
	qLockStaffMembership: `
SELECT user_id FROM partner_user
 WHERE partner_id = ? AND user_id = ?
   AND begda <= CURRENT_TIMESTAMP AND (endda IS NULL OR endda > CURRENT_TIMESTAMP)
 FOR UPDATE
`,
	qPartnerScopedRoles: `SELECT COUNT(*) FROM authorization_role WHERE partner_scoped = TRUE AND id = ANY(CAST(? AS TEXT[]))`,
	qGrantStaffRole: `
INSERT INTO user_permission (user_id, role_id, begda)
SELECT ?, ?, CURRENT_TIMESTAMP
 WHERE NOT EXISTS (SELECT 1 FROM user_permission WHERE user_id = ? AND role_id = ?
                    AND begda <= CURRENT_TIMESTAMP AND (endda IS NULL OR endda >= CURRENT_TIMESTAMP))
RETURNING CONCAT_WS('/', user_id, role_id, begda), CAST(TO_JSONB(user_permission) AS TEXT)
`,
	qRevokeStaffRole: `
WITH changed AS (
UPDATE user_permission SET endda = CURRENT_TIMESTAMP
 WHERE user_id = ? AND role_id = ? AND begda <= CURRENT_TIMESTAMP
   AND (endda IS NULL OR endda >= CURRENT_TIMESTAMP)
 RETURNING *
)
SELECT CONCAT_WS('/', c.user_id, c.role_id, c.begda),
       CAST(TO_JSONB(o) AS TEXT), CAST(TO_JSONB(c) AS TEXT)
  FROM changed c JOIN user_permission o
    ON o.user_id = c.user_id AND o.role_id = c.role_id AND o.begda = c.begda
`,
	qGetRefreshToken: `
SELECT t.user_id, U.first_name, U.last_name, U.user_email, U.status, U.twofa_enabled, p.partner_id, U.phone,
       U.last_login_attempt, t.session_started_at, t.sign_in_method,
       CAST(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - t.session_started_at)) AS BIGINT), t.session_max_seconds,
       t.session_id, t.device_hash, CAST(EXTRACT(EPOCH FROM t.second_factor_at) AS BIGINT)
  FROM user_refresh_token t
  JOIN user_account U ON U.id = t.user_id
` + sessionPartnerJoin + `
 WHERE t.token_hash = ?
   AND t.revoked_at IS NULL
   AND t.expires_at > CURRENT_TIMESTAMP
 FOR UPDATE OF t
`,

	qRevokeRefreshToken: `
UPDATE user_refresh_token SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = ?
`,

	qRevokeAllRefreshTokensForID: `
UPDATE user_refresh_token SET revoked_at = CURRENT_TIMESTAMP
 WHERE user_id = ? AND revoked_at IS NULL
`,

	qInsertTrustedDevice: `
INSERT INTO user_trusted_device (id, user_id, device_fingerprint, device_name, trusted_at, expires_at)
VALUES (nextval('user_trusted_device_seq'), ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP + INTERVAL '30 days')
`,

	qGetTrustedDevices: `
SELECT id, device_name, device_fingerprint, last_seen_at, trusted_at
  FROM user_trusted_device
 WHERE user_id = ?
   AND expires_at > CURRENT_TIMESTAMP
 ORDER BY trusted_at DESC
`,

	qRevokeTrustedDevice: `
DELETE FROM user_trusted_device WHERE id = ? AND user_id = ?
`,

	qUpdateDeviceLastSeen: `
UPDATE user_trusted_device SET last_seen_at = CURRENT_TIMESTAMP
 WHERE user_id = ? AND device_fingerprint = ?
`,

	qUserByPhone: `
SELECT U.id, U.first_name, U.last_name, U.user_email, U.phone, U.locale, U.status, p.partner_id
  FROM user_account U
` + sessionPartnerJoin + `
 WHERE U.phone = ?
`,

	qUserByExternalIdentity: `
SELECT U.id, U.first_name, U.last_name, U.user_email, U.phone, U.locale, U.status, p.partner_id, U.last_login_attempt
  FROM user_account U
` + sessionPartnerJoin + `
  JOIN user_external_identity ei ON ei.user_id = U.id
 WHERE ei.issuer = ? AND ei.subject = ?
`,

	qCreateSocialUser: `
INSERT INTO user_account (id, first_name, last_name, user_email, phone, status, user_name)
VALUES (?, ?, ?, ?, ?, 'A', ?)
`,

	qLinkExternalIdentity: `
INSERT INTO user_external_identity (user_id, provider, issuer, subject, provider_grant)
VALUES (?, ?, ?, ?, ?)
`,

	qStoreIdentityGrant: `UPDATE user_external_identity SET provider_grant = ? WHERE issuer = ? AND subject = ?`,

	qUserIDByEmail: `SELECT id, email_verified_at FROM user_account WHERE user_email = ?`,

	// A changed email is the tenant's word for it; an unchanged one keeps its proof.
	qUpdateTenantMember: `
UPDATE user_account
   SET first_name = ?, last_name = ?,
       email_verified_at = CASE WHEN user_email = ? THEN email_verified_at ELSE CURRENT_TIMESTAMP END,
       email_verification_method = CASE WHEN user_email = ? THEN email_verification_method ELSE 'T' END,
       user_email = ?
 WHERE id = ?`,

	qMarkEmailVerified: `
UPDATE user_account
   SET email_verified_at = CURRENT_TIMESTAMP, email_verification_method = ?
 WHERE id = ? AND user_email IS NOT NULL
`,

	qAnonymizeUserAccount: `
UPDATE user_account
   SET first_name = 'Deleted',
       last_name = 'User',
       user_email = ?,
       email_verified_at = NULL,
       email_verification_method = NULL,
       user_name = ?,
       phone = NULL,
       passtext = NULL,
       passdate = NULL,
       twofa_enabled = FALSE,
       twofa_method = NULL,
       twofa_secret = NULL,
       twofa_backup_codes = NULL,
       twofa_enabled_at = NULL,
       status = 'D',
       deleted_at = CURRENT_TIMESTAMP,
       tokens_valid_after = CURRENT_TIMESTAMP
 WHERE id = ?
`,
	qLockUserAccount:    `SELECT id FROM user_account WHERE id = ? FOR UPDATE`,
	qActiveLegalHold:    `SELECT 1 FROM user_legal_hold WHERE user_id = ? AND released_at IS NULL LIMIT 1`,
	qTokensValidAfter:   `SELECT tokens_valid_after FROM user_account WHERE id = ?`,
	qRevokeAccessTokens: `UPDATE user_account SET tokens_valid_after = CURRENT_TIMESTAMP WHERE id = ? RETURNING tokens_valid_after`,

	qIdentityGrantsForUser: `
SELECT issuer, provider_grant FROM user_external_identity WHERE user_id = ? AND provider_grant IS NOT NULL
`,

	qDeleteExternalIdentities: `
DELETE FROM user_external_identity WHERE user_id = ?
`,

	qDeleteTrustedDevices: `
DELETE FROM user_trusted_device WHERE user_id = ?
`,

	qSetSingleDevicePolicy: `
UPDATE user_account SET single_device_session = ? WHERE id = ?
`,

	// Conditional bulk revoke: only affects users whose single_device_session
	// bit is TRUE. Runs unconditionally before every CreateRefreshToken so
	// the policy is enforced at issuance time without an extra round-trip.
	qRevokePriorOnSingleDevicePolicy: `
UPDATE user_refresh_token
   SET revoked_at = CURRENT_TIMESTAMP
 WHERE user_id = ?
   AND revoked_at IS NULL
   AND EXISTS (SELECT 1 FROM user_account WHERE id = ? AND single_device_session = TRUE)
`,

	// A phone token belongs to whoever registered it last: the CTE
	// deactivates it for every other account in the same statement.
	qInsertDeviceToken: `
WITH released AS (
UPDATE device_token
   SET is_active = FALSE, updated_at = CURRENT_TIMESTAMP
 WHERE token = ? AND user_id <> ? AND is_active
)
INSERT INTO device_token
 (id, user_id, platform, token, app_version, device_model, is_active, created_at, updated_at, last_seen_at)
VALUES
 (nextval('device_token_seq'), ?, ?, ?, ?, ?, TRUE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
ON CONFLICT (user_id, token) DO UPDATE
   SET is_active     = TRUE,
       platform      = EXCLUDED.platform,
       app_version   = EXCLUDED.app_version,
       device_model  = EXCLUDED.device_model,
       updated_at    = CURRENT_TIMESTAMP,
       last_seen_at  = CURRENT_TIMESTAMP
`,

	qDeactivateDeviceToken: `
UPDATE device_token
   SET is_active = FALSE, updated_at = CURRENT_TIMESTAMP
 WHERE user_id = ? AND token = ?
`,

	qGetActiveDeviceTokensForUser: `
SELECT id, platform, token, COALESCE(app_version,''), COALESCE(device_model,''), created_at, COALESCE(last_seen_at, created_at)
  FROM device_token
 WHERE user_id = ? AND is_active = TRUE
`,

	qDeactivateDeviceTokensForUser: `
UPDATE device_token
   SET is_active = FALSE, updated_at = CURRENT_TIMESTAMP
 WHERE user_id = ?
`,

	// expires_at is bound from otp_ttl_seconds (the last placeholder),
	// not hard-coded, so the DB row lifetime matches the value echoed to
	// the client and OTPHandler's token TTL. (KR-005.)
	qGenerateOTP: `
INSERT INTO user_otp (id, user_id, code, purpose, expires_at, attempts)
VALUES (nextval('user_otp_seq'), ?, ?, ?, CURRENT_TIMESTAMP + INTERVAL '1 second' * ?, 0)
RETURNING id
`,

	qVerifyOTP: `
SELECT id, code, attempts FROM user_otp
 WHERE user_id = ?
   AND purpose = ?
   AND expires_at > CURRENT_TIMESTAMP
 ORDER BY id DESC LIMIT 1
`,

	qIncrementOTP: `
UPDATE user_otp SET attempts = attempts + 1
 WHERE user_id = ?
   AND id = (SELECT MAX(id) FROM user_otp WHERE user_id = ?)
`,

	qClaimOTPAttempt: `
UPDATE user_otp SET attempts = attempts + 1 WHERE id = ? AND attempts < ?
RETURNING id
`,

	qClearOTP: `
DELETE FROM user_otp WHERE user_id = ?
`,

	qConsumeOTPByID: `
DELETE FROM user_otp WHERE id = ? AND code = ?
RETURNING id
`,
}

// sessionTimeout reads session_timeout per call so a config RELOAD applies
// to the next session without a restart.
func sessionTimeout() time.Duration {
	return time.Duration(config.Config().SessionTimeout) * time.Second
}

func refreshTokenExpiry() time.Time {
	return time.Now().Add(config.Config().RefreshTokenTTL)
}

type LocalUserService struct {
	database       port.DatabaseRepository
	queryService   port.QueryService
	jwtSecret      []byte
	passwordPolicy model.PasswordPolicy
	Issuer         string
	// ConsentService is optional. When set, signup flows that create a new
	// user_account (social, phone OTP) record consent inside the account
	// creation transaction. When nil, consent recording is skipped.
	ConsentService ConsentService
	// OAuthTokens is optional. When set, EndMembership also revokes the
	// user's authorization-server refresh tokens.
	OAuthTokens port.OAuthTokenStore
	// TenantDomains is optional. When set, a Google Workspace sign-in whose
	// hosted domain the user's partner holds counts as the partner's own
	// identity provider (SignInTenant).
	TenantDomains *domain.Service
	// GrantRevoker revokes the provider grants of a deleted account; Journal
	// records a revocation that failed. Both are optional.
	GrantRevoker port.IdentityGrantRevoker
	Journal      logger.ApplicationLogger
	// Deletable, when set, can refuse an account deletion: CheckDeletable
	// returns its error before any re-authentication proof is spent.
	Deletable func(ctx context.Context, userID int64) error
	// OnDeleted steps run in order inside DeleteAccount's transaction after
	// the account is anonymized, e.g. approval.Service.WithdrawForUser; an
	// error rolls the deletion back.
	OnDeleted []func(ctx context.Context, tx port.TxQueryService, userID int64) error
	// AfterDeleted steps run in order once the deletion is committed, e.g. to
	// remove stored objects; a failure is journaled.
	AfterDeleted []func(ctx context.Context, userID int64) error
	// SignInNotifier sends new-device notices and step-up codes; optional
	// unless notify_new_device_signin or stepup_new_device is on.
	SignInNotifier SignInNotifier

	// Ctx is the parent context used by every service method that needs
	// to issue a DB query. Set by NewLocalUserService / Init from the
	// caller-supplied ctx so process-shutdown propagates through. May
	// be replaced post-construction (e.g. on graceful shutdown) by
	// re-assigning the field directly. Falls back to context.Background()
	// when unset so legacy callers that constructed LocalUserService
	// by struct-literal still work.
	//
	// LIMITATION: this is a process-lifetime ctx, NOT a per-request
	// ctx. A slow query here will continue to occupy a connection
	// even after the originating HTTP request has been cancelled by
	// the client. The fix is to thread ctx through every method on
	// UserService, but that is a breaking API change requiring every
	// downstream consumer to update every call site. Tracked as a
	// future major-version migration; for now the impact is bounded
	// because pgxpool reaps idle connections aggressively and queries
	// that genuinely take >5s under load are rare in this codebase.
	Ctx context.Context

	tokenCutoffLocks [64]sync.Mutex         // per-user stripes: a cache fill must not overwrite a newer revocation
	tokenCutoffs     *cache.LRU[int, int64] // user id → tokens_valid_after (unix s, 0 = none)
}

const tokenCutoffCacheEntries = 100_000

// ctx returns the active service context, defaulting to
// context.Background() when the field is unset. Centralized so the
// fallback is in one place rather than 39 branches across the file.
func (s *LocalUserService) ctx() context.Context {
	if s.Ctx == nil {
		return context.Background()
	}
	return s.Ctx
}

// EmailFor satisfies port.RecipientResolver. Returns the user's
// stored email address (already normalized at write-time) or "" when
// the user has no email — deleted accounts, OTP-only signups, or
// "Hide My Email" Apple-relay accounts that were never updated.
func (s *LocalUserService) EmailFor(userID int) (string, error) {
	session, err := s.GetUserById(userID)
	if err != nil {
		return "", err
	}
	if session == nil {
		return "", nil
	}
	return session.Email, nil
}

// PhoneFor satisfies port.RecipientResolver. Returns the user's
// E.164 phone, or "" when the user has no phone on file.
func (s *LocalUserService) PhoneFor(userID int) (string, error) {
	session, err := s.GetUserById(userID)
	if err != nil {
		return "", err
	}
	if session == nil {
		return "", nil
	}
	return session.PhoneNumber, nil
}

func NewLocalUserService(ctx context.Context, database port.DatabaseRepository, jwtSecret string, issuer string) (*LocalUserService, error) {
	svc := &LocalUserService{
		Issuer: issuer,
	}
	if err := svc.Init(ctx, database, jwtSecret); err != nil {
		return nil, err
	}
	return svc, nil
}

func (r *LocalUserService) Init(ctx context.Context, database port.DatabaseRepository, jwtSecret string) error {
	r.database = database
	r.Ctx = ctx
	r.queryService = database.GetQueryService(ctx, LocalUserQueries)
	r.jwtSecret = []byte(jwtSecret)
	r.tokenCutoffs = cache.NewLRU[int, int64](tokenCutoffCacheEntries, nil)
	if r.Issuer == "" {
		r.Issuer = "keel"
	}
	r.passwordPolicy = model.PasswordPolicy{
		PasswordExpire:    90,
		MinPasswordLength: 8,
		MinPasswordUpper:  1,
		MinPasswordLower:  1,
		MinPasswordDigit:  1,
		MaxAttempts:       5,
		// AutoLogout / AutoUnlock are stored as nanoseconds so they can be
		// compared against time.Time.UnixNano() differences without unit drift.
		AutoLogout: int64(5 * time.Minute),
		AutoUnlock: int64(5 * time.Minute),
	}
	res, err := r.queryService.Query(ctx, qUserAccountPolicy)
	if err != nil {
		return err
	}
	for _, row := range res.Rows {
		policy := common.AsString(row[0])
		if !applyPolicy(&r.passwordPolicy, policy, int(common.AsInt32(row[1]))) {
			return fmt.Errorf("unknown password policy found in database: %s", policy)
		}
	}
	return nil
}

// applyPolicy sets one policy type on p and reports whether the type is known.
// Policies that are not password rules are known and leave p unchanged.
func applyPolicy(p *model.PasswordPolicy, policyType string, value int) bool {
	switch policyType {
	case "PASSWORD_EXPIRE_DAYS":
		p.PasswordExpire = value
	case "MIN_PASSWORD_LENGTH":
		p.MinPasswordLength = value
	case "MIN_PASSWORD_UPPER":
		p.MinPasswordUpper = value
	case "MIN_PASSWORD_LOWER":
		p.MinPasswordLower = value
	case "MIN_PASSWORD_DIGIT":
		p.MinPasswordDigit = value
	case "MIN_PASSWORD_SPECIAL":
		p.MinPasswordSpecial = value
	case "MAX_ATTEMPTS":
		p.MaxAttempts = value
	case "AUTO_UNLOCK_MINUTES":
		p.AutoUnlock = int64(value) * int64(time.Minute)
	case "AUTO_LOGOUT_MINUTES":
		p.AutoLogout = int64(value) * int64(time.Minute)
	case PolicySSORequired, PolicySessionMaxHours, PolicySSOJITCreate:
	default:
		return false
	}
	return true
}

// policyFor returns the password rules for a user: the global rules with the
// user's partner's own values over them. A failed lookup is an error, never
// the weaker global rules.
func (s *LocalUserService) policyFor(userID int) (model.PasswordPolicy, error) {
	policy := s.passwordPolicy
	res, err := s.queryService.Query(s.ctx(), qUserPolicies, userID)
	if err != nil {
		return model.PasswordPolicy{}, fmt.Errorf("user: password policy lookup: %w", err)
	}
	for _, row := range res.Rows {
		applyPolicy(&policy, common.AsString(row[0]), int(common.AsInt32(row[1])))
	}
	return policy, nil
}

// GetPasswordPolicy returns the global rules; a partner's own apply at sign-in
// and password change.
func (r *LocalUserService) GetPasswordPolicy() model.PasswordPolicy {
	return r.passwordPolicy
}

// checkAccountStatus admits only an active account, or a self-locked one whose
// auto-unlock window has passed; every other status, including an unknown
// code, is refused. A self-lock without a recorded attempt has no window to
// anchor and is admitted. Every sign-in and refresh path goes through it.
func (s *LocalUserService) checkAccountStatus(userID int, uStatus string, lastAttempt time.Time) error {
	switch uStatus {
	case UserStatusActive:
		return nil
	case UserStatusSelfLocked:
		if lastAttempt.IsZero() {
			return nil
		}
		policy, err := s.policyFor(userID)
		if err != nil {
			return err
		}
		if policy.AutoUnlock <= time.Now().UnixNano()-lastAttempt.UnixNano() {
			return nil
		}
	case UserStatusExpired:
		return fmt.Errorf("%w: user account is expired", ErrAccountUnavailable)
	}
	return fmt.Errorf("%w: user account is locked", ErrAccountUnavailable)
}

func (r *LocalUserService) GetUserMenu(userid int) ([]model.UserMenu, error) {
	ctx := r.ctx()
	res, err := r.queryService.Query(ctx, qUserMenu, userid)
	if err != nil {
		return nil, err
	}
	var m []model.UserMenu
	for _, row := range res.Rows {
		m = append(m, model.UserMenu{
			Menu:        common.AsString(row[1]),
			MenuCaption: common.AsString(row[5]),
			PageCaption: common.AsString(row[3]),
			Url:         common.AsString(row[4]),
			MenuOrder:   int(common.AsInt32(row[6])),
			PageOrder:   int(common.AsInt32(row[7])),
			MenuIcon:    common.AsString(row[8]),
			PageIcon:    common.AsString(row[9]),
		})
	}
	return m, nil
}

func (s *LocalUserService) AddUserHistory(id int, byId int, clientaddress, actionType string, status string, objectName string) error {
	var actor any
	if byId > 0 {
		actor = byId
	}
	_, err := s.queryService.Query(s.ctx(), qAddUserActivity, id, time.Now(), actionType, status, objectName, clientaddress, actor)
	return err
}

// bumpLoginAttempts atomically increments user_account.login_attempts
// for the given user and returns the post-increment value. When the
// returned value crosses the policy ceiling, the account is flipped
// to self-locked status. Used by every brute-force-protected verify
// path (password, 2FA, backup code) so two concurrent failed attempts
// never both observe `attempts == n` and both write `n+1` (MAJOR 8).
func (s *LocalUserService) bumpLoginAttempts(userID int, reason string) (int, error) {
	ctx := s.ctx()
	res, err := s.queryService.Query(ctx, qBumpLoginAttempt, time.Now(), userID)
	if err != nil {
		return 0, err
	}
	attempts := 0
	if res != nil && len(res.Rows) > 0 {
		attempts = int(common.AsInt32(res.Rows[0][0]))
	}
	policy, err := s.policyFor(userID)
	if err != nil {
		return attempts, err
	}
	if attempts >= policy.MaxAttempts {
		_, _ = s.queryService.Query(ctx, qSetLockStatus, UserStatusSelfLocked, time.Now(), userID)
		_ = s.AddUserHistory(userID, 0, "", UserActivityLock, UserStatusSelfLocked, reason)
	}
	return attempts, nil
}

// verifyPasswordByID looks the hash up by id, so users whose Subject is not a
// user_name can still re-authenticate, and counts a mismatch as a failed login.
func (s *LocalUserService) verifyPasswordByID(userID int, password string) (bool, error) {
	ctx := s.ctx()
	res, err := s.queryService.Query(ctx, qUserById, userID)
	if err != nil {
		return false, err
	}
	if len(res.Rows) == 0 {
		return false, fmt.Errorf("user not found")
	}
	row := res.Rows[0]
	uStatus := common.AsString(row[5])
	lastAttempt, _ := row[9].(time.Time)
	if err := s.checkAccountStatus(userID, uStatus, lastAttempt); err != nil {
		return false, err
	}
	if row[7] == nil {
		return false, fmt.Errorf("password authentication not enabled for this account")
	}
	passtext := common.AsString(row[7])
	if bcrypt.CompareHashAndPassword([]byte(passtext), []byte(password)) != nil {
		_, _ = s.bumpLoginAttempts(userID, "re-auth-fail")
		return false, nil
	}
	_, _ = s.queryService.Query(ctx, qSetLastLogin, time.Now(), userID)
	return true, nil
}

func (s *LocalUserService) VerifyPasswordByID(userID int, password string) (bool, error) {
	return s.verifyPasswordByID(userID, password)
}

func (s *LocalUserService) GetUserById(userId int) (*model.UserSession, error) {
	ctx := s.ctx()
	res, err := s.queryService.Query(ctx, qUserById, userId)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, fmt.Errorf("user account not found for userid: %d", userId)
	}
	row := res.Rows[0]
	userAccountId := int(common.AsInt64(row[0]))
	uStatus := common.AsString(row[5])
	lastAttempt, _ := row[9].(time.Time)

	if err := s.checkAccountStatus(userAccountId, uStatus, lastAttempt); err != nil {
		return nil, err
	}

	session := &model.UserSession{
		Id:          userAccountId,
		Subject:     common.AsString(row[1]),
		Issuer:      s.Issuer,
		FirstName:   common.AsString(row[2]),
		LastName:    common.AsString(row[3]),
		Email:       common.AsString(row[4]),
		PhoneNumber: common.AsString(row[11]),
		Status:      uStatus,
		Provider:    "local",
		ExpiresAt:   time.Now().Add(sessionTimeout()).Unix(),
		IssuedAt:    time.Now().Unix(),
		// The 2FA step tells a TOTP login token from a step-up one by it.
		TwoFactorEnabled: common.AsBool(row[12]),
	}

	partnerRes, err := s.queryService.Query(ctx, qPartnerUserByid, userAccountId)
	if err == nil && len(partnerRes.Rows) > 0 {
		session.PartnerId = common.AsInt64(partnerRes.Rows[0][10])
	}

	return session, nil
}

// ListPartners returns the user's current memberships in session order: the
// first is the partner GetUserById and the login paths put in the session.
func (s *LocalUserService) ListPartners(userID int) ([]model.PartnerMembership, error) {
	res, err := s.queryService.Query(s.ctx(), qListPartners, userID)
	if err != nil {
		return nil, fmt.Errorf("list partners for user %d: %w", userID, err)
	}
	out := make([]model.PartnerMembership, 0, len(res.Rows))
	for _, row := range res.Rows {
		m := model.PartnerMembership{PartnerID: common.AsInt64(row[0])}
		m.Begda, _ = row[1].(time.Time)
		if endda, ok := row[2].(time.Time); ok {
			m.Endda = &endda
		}
		out = append(out, m)
	}
	return out, nil
}

// loginRow resolves a login identifier by user_name, then by user_email.
func (s *LocalUserService) loginRow(ctx context.Context, identifier string) ([]any, error) {
	res, err := s.queryService.Query(ctx, qUserByLogin, identifier)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		email := normalizeEmail(identifier)
		if !strings.Contains(email, "@") {
			return nil, fmt.Errorf("user account not found for username: %s", identifier)
		}
		if res, err = s.queryService.Query(ctx, qUserByLoginEmail, email); err != nil {
			return nil, err
		}
		if len(res.Rows) == 0 {
			return nil, fmt.Errorf("user account not found for username: %s", identifier)
		}
	}
	return res.Rows[0], nil
}

func (s *LocalUserService) GetUserByLogin(username string, password string) (*model.UserSession, error) {
	ctx := s.ctx()
	row, err := s.loginRow(ctx, username)
	if err != nil {
		return nil, err
	}
	userAccountId := int(common.AsInt64(row[0]))
	uStatus := common.AsString(row[5])
	passdate, _ := row[6].(time.Time)
	attempts := int(common.AsInt32(row[8]))
	lastAttempt, _ := row[9].(time.Time)

	if err := s.checkAccountStatus(userAccountId, uStatus, lastAttempt); err != nil {
		return nil, err
	}
	if row[7] == nil {
		return nil, fmt.Errorf("password authentication not enabled for this account")
	}
	passtext := common.AsString(row[7])
	if bcrypt.CompareHashAndPassword([]byte(passtext), []byte(password)) != nil {
		// Atomic increment closes the read-then-write race that
		// previously let two parallel failed attempts both write
		// the same counter value (MAJOR 8). bumpLoginAttempts also
		// flips status to self-locked when the ceiling is crossed.
		newAttempts, _ := s.bumpLoginAttempts(userAccountId, "password-attempts-exceeded")
		s.AddUserHistory(userAccountId, 0, "", UserActivityFailed, "A", "")
		if policy, policyErr := s.policyFor(userAccountId); policyErr != nil || newAttempts >= policy.MaxAttempts {
			return nil, fmt.Errorf("too many failed login attempts, user account is locked")
		}
		_ = attempts // legacy local kept for clarity; not used after the bump
		return nil, fmt.Errorf("invalid password")
	}

	session := &model.UserSession{
		Id:          userAccountId,
		Subject:     common.AsString(row[1]),
		Issuer:      s.Issuer,
		FirstName:   common.AsString(row[2]),
		LastName:    common.AsString(row[3]),
		Email:       common.AsString(row[4]),
		PhoneNumber: common.AsString(row[11]),
		Status:      uStatus,
		Provider:    "local",
		ExpiresAt:   time.Now().Add(sessionTimeout()).Unix(),
		IssuedAt:    time.Now().Unix(),
	}
	policy, policyErr := s.policyFor(userAccountId)
	if policyErr != nil {
		return nil, policyErr
	}
	if passdate.AddDate(0, 0, policy.PasswordExpire).Before(time.Now()) {
		return nil, fmt.Errorf("password expired")
	}
	s.AddUserHistory(userAccountId, 0, "", UserActivityLogin, "A", "")
	s.queryService.Query(ctx, qSetLastLogin, time.Now(), userAccountId)

	// Stamp the session partner. A failed lookup refuses the login; a session
	// with partner 0 is only for a user who has no partner.
	partnerRes, err := s.queryService.Query(ctx, qPartnerUserByid, userAccountId)
	if err != nil {
		return nil, fmt.Errorf("user: session partner lookup: %w", err)
	}
	if len(partnerRes.Rows) > 0 {
		session.PartnerId = common.AsInt64(partnerRes.Rows[0][10])
	}

	return session, nil
}

func (s *LocalUserService) GetUserByUsername(username string) (*model.UserSession, error) {
	row, err := s.loginRow(s.ctx(), username)
	if err != nil {
		return nil, err
	}
	session := s.newSession(
		int(common.AsInt64(row[0])),
		common.AsString(row[2]),
		common.AsString(row[3]),
		common.AsString(row[4]),
		common.AsString(row[5]),
		"local",
	)
	session.Subject = common.AsString(row[1])
	session.PhoneNumber = common.AsString(row[11])
	return session, nil
}

// GetUserByEmail looks up a user by email and returns a session-shaped
// model. This is a read-only lookup — it does NOT log a login event or
// touch last_login_attempt; callers that intend the session as the keel
// for a real login (rather than internal lookup, e.g. inside ValidateLoginToken
// or social-login email-link branches) must record the activity themselves.
func (s *LocalUserService) GetUserByEmail(email string) (*model.UserSession, error) {
	ctx := s.ctx()
	email = normalizeEmail(email)
	res, err := s.queryService.Query(ctx, qPartnerUserByEmail, email)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, fmt.Errorf("%w: email %s", ErrNoAccount, email)
	}
	row := res.Rows[0]
	userAccountId := int(common.AsInt64(row[0]))
	uStatus := common.AsString(row[4])
	lastAttempt, _ := row[8].(time.Time)

	if err := s.checkAccountStatus(userAccountId, uStatus, lastAttempt); err != nil {
		return nil, err
	}
	session := &model.UserSession{
		Id:          userAccountId,
		Subject:     common.AsString(row[1]) + " " + common.AsString(row[2]),
		Issuer:      s.Issuer,
		FirstName:   common.AsString(row[1]),
		LastName:    common.AsString(row[2]),
		Email:       common.AsString(row[3]),
		PhoneNumber: common.AsString(row[11]),
		PartnerId:   common.AsInt64(row[10]),
		Provider:    "local",
		ExpiresAt:   time.Now().Add(sessionTimeout()).Unix(),
		IssuedAt:    time.Now().Unix(),
	}
	return session, nil
}

func (s *LocalUserService) SetPassword(userid int, password string) error {
	policy, err := s.policyFor(userid)
	if err != nil {
		return err
	}
	if err := policy.Check(password); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), EncryptionCost)
	if err != nil {
		return err
	}
	ctx := s.ctx()
	_, err = s.queryService.Query(ctx, qSetPassword, time.Now(), hash, userid)
	if err != nil {
		return err
	}
	// Password change invalidates every active session — attacker's stale
	// refresh token must not continue to work after credential rotation.
	s.revokeAllRefreshTokens(userid)
	return s.AddUserHistory(userid, 0, "", UserActivityPasswd, "A", "")
}

// LogoutEverywhere revokes all active refresh tokens for a user. Public
// alias for consumers that want to expose a "log out of all devices"
// action without tying it to a password change or 2FA event.
func (s *LocalUserService) LogoutEverywhere(userID int) error {
	return s.revokeAllRefreshTokens(userID)
}

// revokeAllRefreshTokens is the package-internal primitive invoked from
// every sensitive-event method. Silent on error — revocation is defense
// in depth; the caller's primary action (SetPassword, 2FA toggle, etc.)
// has already committed by the time we're here.
func (s *LocalUserService) revokeAllRefreshTokens(userID int) error {
	_, err := s.queryService.Query(s.ctx(), qRevokeAllRefreshTokensForID, userID)
	return err
}

// CreateJWT signs the session, first setting SecondFactorRequired: whether the
// user holds a role flagged requires_second_factor.
func (s *LocalUserService) CreateJWT(u *model.UserSession) (string, error) {
	res, err := s.queryService.Query(s.ctx(), qSecondFactorRequired, u.Id)
	if err != nil {
		return "", fmt.Errorf("create token: second-factor roles: %w", err)
	}
	u.SecondFactorRequired = len(res.Rows) > 0
	return u.GetToken().SignedString(s.jwtSecret)
}

// ParseJWT validates the bearer token and returns the parsed session.
// Pins the signing algorithm to HMAC-SHA — rejects `none`, RS256, ES256,
// or any other alg the attacker might submit in the header. jwt/v5 also
// validates RegisteredClaims.ExpiresAt automatically once the embedded
// claim is populated (UserSession.SyncTimestamps does this on issuance).
func (s *LocalUserService) ParseJWT(tokenString string) (*model.UserSession, error) {
	token, err := jwt.ParseWithClaims(tokenString, &model.UserSession{}, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return s.jwtSecret, nil
	}, jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*model.UserSession)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	// As of v0.4.3 the wire format only carries the embedded
	// RegisteredClaims (`iss`, `sub`, `exp`, `iat`); the in-Go
	// mirror fields on UserSession are tagged `json:"-"` to keep
	// the JWT body lean. Callers that read session.Subject /
	// session.Issuer / session.ExpiresAt / session.IssuedAt
	// directly need those mirrors hydrated from the validated
	// claims before we hand the session back.
	claims.HydrateFromRegisteredClaims()
	if err := s.checkAccessTokenCutoff(claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// checkAccessTokenCutoff fails closed: a cutoff that cannot be read rejects the token.
func (s *LocalUserService) checkAccessTokenCutoff(session *model.UserSession) error {
	if session.Id <= 0 {
		return nil
	}
	cutoff, cached := int64(0), false
	if s.tokenCutoffs != nil {
		cutoff, cached = s.tokenCutoffs.Get(session.Id)
	}
	if !cached && s.tokenCutoffs != nil {
		lock := s.tokenCutoffLock(session.Id)
		lock.Lock()
		defer lock.Unlock()
		cutoff, cached = s.tokenCutoffs.Get(session.Id)
	}
	if !cached {
		res, err := s.queryService.Query(s.ctx(), qTokensValidAfter, session.Id)
		if err != nil {
			return fmt.Errorf("access token cutoff: %w", err)
		}
		if len(res.Rows) > 0 {
			if at, ok := common.AsTimeOK(res.Rows[0][0]); ok {
				cutoff = at.Unix()
			}
		}
		if ttl := config.Config().AccessRevocationCacheTTL; ttl > 0 && s.tokenCutoffs != nil {
			s.tokenCutoffs.Set(session.Id, cutoff, ttl)
		}
	}
	// iat has whole-second precision, so a token minted in the cutoff second is revoked too.
	if cutoff > 0 && session.IssuedAt <= cutoff {
		return ErrAccessTokenRevoked
	}
	return nil
}

// RevokeAccessTokens invalidates every access token issued to the user so far.
// Other nodes honor it within access_revocation_cache_ttl.
// EffectivePolicies returns the policies that apply to a partner's users: the
// partner's own value for each policy type, else the global value. A
// partnerID of 0 returns the global policies.
func (s *LocalUserService) EffectivePolicies(partnerID int64) (map[string]int, error) {
	if partnerID < 0 {
		partnerID = 0
	}
	res, err := s.queryService.Query(s.ctx(), qEffectivePolicies, partnerID)
	if err != nil {
		return nil, err
	}
	policies := make(map[string]int, len(res.Rows))
	for _, row := range res.Rows {
		policies[common.AsString(row[0])] = int(common.AsInt32(row[1]))
	}
	return policies, nil
}

// CheckSignInMethod refuses a sign-in with ErrSSORequired when the SSO_REQUIRED
// policy of the user's partner, else the global one, does not admit method.
// The user's partner is resolved in the same lookup; a failed lookup refuses.
func (s *LocalUserService) CheckSignInMethod(userID int, method string) error {
	switch method {
	case SignInPassword, SignInOTP, SignInExternal, SignInTenant:
	default:
		return fmt.Errorf("user: unknown sign-in method %q", method)
	}
	if userID <= 0 {
		return fmt.Errorf("user: user id is required")
	}
	res, err := s.queryService.Query(s.ctx(), qUserPolicies, userID)
	if err != nil {
		return fmt.Errorf("user: sign-in policy lookup: %w", err)
	}
	for _, row := range res.Rows {
		if common.AsString(row[0]) == PolicySSORequired && !ssoAdmits(int(common.AsInt32(row[1])), method) {
			return ErrSSORequired
		}
	}
	return nil
}

// ssoAdmits reports whether a session that signed in by method satisfies an
// SSO_REQUIRED value. An unknown method or a value above the known ones gets
// the strictest reading.
func ssoAdmits(required int, method string) bool {
	switch {
	case required <= 0:
		return true
	case required == SSOAnyIdentity:
		return method == SignInExternal || method == SignInTenant
	default:
		return method == SignInTenant
	}
}

// ExternalSignInMethod classifies a verified external sign-in for a user of
// partnerID: SignInTenant when the identity comes from the partner's own
// identity provider, else SignInExternal. Today that is a Google Workspace
// account whose hosted domain the partner holds by identity-grade evidence;
// without TenantDomains nothing is proven.
func (s *LocalUserService) ExternalSignInMethod(partnerID int64, id ExternalIdentity) (string, error) {
	if err := id.validate(); err != nil {
		return "", err
	}
	if partnerID <= 0 || s.TenantDomains == nil || id.Provider != "google" || id.Issuer != GoogleIssuer || id.HostedDomain == "" {
		return SignInExternal, nil
	}
	holder, err := s.TenantDomains.IdentityHolder(s.ctx(), id.HostedDomain)
	if errors.Is(err, domain.ErrNotHeld) {
		return SignInExternal, nil
	}
	if err != nil {
		return "", fmt.Errorf("user: identity domain lookup: %w", err)
	}
	if holder == partnerID {
		return SignInTenant, nil
	}
	return SignInExternal, nil
}

// Members returns up to max_list_page_size current members of the partner
// whose name contains search, ignoring case; an empty search matches all.
func (s *LocalUserService) Members(partnerID int64, search string) ([]Member, error) {
	search = strings.ToLower(strings.TrimSpace(search))
	if partnerID <= 0 {
		return nil, ErrNoMembership
	}
	if utf8.RuneCountInString(search) > MaxMemberSearch {
		return nil, model.NewBadRequest(fmt.Sprintf("search is at most %d characters", MaxMemberSearch))
	}
	pattern := "%" + memberLikeEscaper.Replace(search) + "%"
	res, err := s.queryService.Query(s.ctx(), qMembers, partnerID, pattern, config.Config().MaxListPageSize)
	if err != nil {
		return nil, fmt.Errorf("members of partner %d: %w", partnerID, err)
	}
	out := make([]Member, 0, len(res.Rows))
	for _, row := range res.Rows {
		out = append(out, Member{UserID: common.AsInt64(row[0]), Name: common.AsString(row[1])})
	}
	return out, nil
}

// EndMembership ends the user's open membership of the partner and, in the
// same transaction, ends the user's open role assignments and revokes every
// refresh and access token. A user belongs to one partner at a time, so
// nothing else depends on them.
func (s *LocalUserService) EndMembership(ctx context.Context, partnerID int64, actorID, userID int, reason string) error {
	if userID <= 0 || partnerID <= 0 {
		return ErrNoMembership
	}
	lock := s.tokenCutoffLock(userID)
	lock.Lock()
	defer lock.Unlock()
	err := data.InTx(ctx, s.database, LocalUserQueries, func(tx port.TxQueryService) error {
		ended, err := tx.Query(ctx, qEndMembership, userID, partnerID)
		if err != nil {
			return err
		}
		if len(ended.Rows) == 0 {
			return ErrNoMembership
		}
		if err := s.logChange(ctx, tx, "partner_user", model.ChangeUpdate, partnerID, actorID, ended.Rows[0]); err != nil {
			return err
		}
		roles, err := tx.Query(ctx, qEndPermissions, userID)
		if err != nil {
			return fmt.Errorf("end role assignments: %w", err)
		}
		for _, row := range roles.Rows {
			if err := s.logChange(ctx, tx, "user_permission", model.ChangeUpdate, partnerID, actorID, row); err != nil {
				return err
			}
		}
		return s.revokeTokensTx(ctx, tx, userID)
	})
	if err != nil {
		return fmt.Errorf("end membership: %w", err)
	}
	return errors.Join(s.revokedTokens(ctx, userID),
		s.AddUserHistory(userID, 0, "", UserActivityMembershipEnd, UserStatusActive, fmt.Sprintf("partner:%d %s", partnerID, reason)))
}

func (s *LocalUserService) Staff(ctx context.Context, partnerID int64) ([]StaffMember, error) {
	if partnerID <= 0 {
		return nil, ErrNoMembership
	}
	res, err := s.queryService.Query(ctx, qStaff, partnerID, config.Config().MaxListPageSize)
	if err != nil {
		return nil, fmt.Errorf("staff of partner %d: %w", partnerID, err)
	}
	out := make([]StaffMember, 0, len(res.Rows))
	for _, row := range res.Rows {
		member := StaffMember{UserID: common.AsInt64(row[0]), Name: common.AsString(row[1]), Email: common.AsString(row[2])}
		if err := json.Unmarshal([]byte(common.AsString(row[3])), &member.Roles); err != nil {
			return nil, fmt.Errorf("decode staff roles for user %d: %w", member.UserID, err)
		}
		out = append(out, member)
	}
	return out, nil
}

// GrantPartnerRole grants a partner-scoped role to a current member; a role
// the member already holds is left as is.
func (s *LocalUserService) GrantPartnerRole(ctx context.Context, partnerID int64, actorID, userID int, roleID string) error {
	return data.InTx(ctx, s.database, LocalUserQueries, func(tx port.TxQueryService) error {
		return s.grantPartnerRoleTx(ctx, tx, partnerID, actorID, userID, roleID)
	})
}

func (s *LocalUserService) grantPartnerRoleTx(ctx context.Context, tx port.TxQueryService, partnerID int64, actorID, userID int, roleID string) error {
	if err := s.checkStaffRole(ctx, tx, partnerID, actorID, userID, roleID); err != nil {
		return err
	}
	res, err := tx.Query(ctx, qGrantStaffRole, userID, roleID, userID, roleID)
	if err != nil || len(res.Rows) == 0 {
		return err
	}
	return s.logChange(ctx, tx, "user_permission", model.ChangeInsert, partnerID, actorID, res.Rows[0])
}

// RevokePartnerRole ends a member's grant of a partner-scoped role and, in the
// same transaction, revokes their tokens.
func (s *LocalUserService) RevokePartnerRole(ctx context.Context, partnerID int64, actorID, userID int, roleID string) error {
	lock := s.tokenCutoffLock(userID)
	lock.Lock()
	defer lock.Unlock()
	err := data.InTx(ctx, s.database, LocalUserQueries, func(tx port.TxQueryService) error {
		if err := s.checkStaffRole(ctx, tx, partnerID, actorID, userID, roleID); err != nil {
			return err
		}
		res, err := tx.Query(ctx, qRevokeStaffRole, userID, roleID)
		if err != nil {
			return err
		}
		if len(res.Rows) == 0 {
			return ErrNoRoleGrant
		}
		if err := s.logChange(ctx, tx, "user_permission", model.ChangeUpdate, partnerID, actorID, res.Rows[0]); err != nil {
			return err
		}
		return s.revokeTokensTx(ctx, tx, userID)
	})
	if err != nil {
		return err
	}
	return s.revokedTokens(ctx, userID)
}

func (s *LocalUserService) checkStaffRole(ctx context.Context, tx port.TxQueryService, partnerID int64, actorID, userID int, roleID string) error {
	switch {
	case partnerID <= 0 || userID <= 0:
		return ErrNoMembership
	case actorID == userID:
		return ErrSelfAction
	case roleID == "":
		return ErrRoleNotPartnerScope
	}
	if member, err := s.lockMembership(ctx, tx, partnerID, userID); err != nil {
		return err
	} else if !member {
		return ErrNoMembership
	}
	res, err := tx.Query(ctx, qStaffRoleCheck, partnerID, actorID, roleID)
	if err != nil {
		return fmt.Errorf("check staff role: %w", err)
	}
	switch {
	case len(res.Rows) == 0 || !common.AsBool(res.Rows[0][0]):
		return ErrNoMembership
	case !common.AsBool(res.Rows[0][1]):
		return ErrRoleNotPartnerScope
	}
	return nil
}

// lockMembership reports whether userID is a current member of partnerID and
// locks that membership until tx ends, so a role cannot be granted to a member
// whose membership, and with it every role, is being ended concurrently.
func (s *LocalUserService) lockMembership(ctx context.Context, tx port.TxQueryService, partnerID int64, userID int) (bool, error) {
	res, err := tx.Query(ctx, qLockStaffMembership, partnerID, userID)
	if err != nil {
		return false, fmt.Errorf("lock membership: %w", err)
	}
	return len(res.Rows) > 0, nil
}

// logChange records a row written by named SQL in tx; see data.ChangeRecorder.
func (s *LocalUserService) logChange(ctx context.Context, tx port.QueryService, tableName, action string, partnerID int64, actorID int, row []any) error {
	return data.ChangeRecorder{DB: s.database}.Record(ctx, tx, tableName, action, partnerID, actorID, row)
}

func (s *LocalUserService) RevokeAccessTokens(userID int) error {
	lock := s.tokenCutoffLock(userID)
	lock.Lock()
	defer lock.Unlock()
	res, err := s.queryService.Query(s.ctx(), qRevokeAccessTokens, userID)
	if err != nil {
		return err
	}
	if len(res.Rows) == 0 {
		return fmt.Errorf("revoke access tokens: user %d not found", userID)
	}
	if ttl := config.Config().AccessRevocationCacheTTL; ttl > 0 && s.tokenCutoffs != nil {
		at, ok := common.AsTimeOK(res.Rows[0][0])
		if !ok {
			return fmt.Errorf("revoke access tokens: invalid cutoff for user %d", userID)
		}
		s.tokenCutoffs.Set(userID, at.Unix(), ttl)
	} else {
		s.forgetTokenCutoff(userID)
	}
	return nil
}

func (s *LocalUserService) tokenCutoffLock(userID int) *sync.Mutex {
	return &s.tokenCutoffLocks[uint(userID)%uint(len(s.tokenCutoffLocks))]
}

func (s *LocalUserService) forgetTokenCutoff(userID int) {
	if s.tokenCutoffs != nil {
		s.tokenCutoffs.Delete(userID)
	}
}

// --- Refresh Token ---

// CreateRefreshToken starts the session's sign-in session from device and
// sets session.SessionID. signInMethod is a sign_in_method code, or empty when
// unknown; an unknown method cannot refresh once SSO is required. The session
// partner's sign-in networks must admit device.ClientIP, and past
// max_sessions_per_user the oldest sessions end.
func (s *LocalUserService) CreateRefreshToken(session *model.UserSession, device SessionDevice) (string, error) {
	if session == nil || session.Id <= 0 {
		return "", fmt.Errorf("create refresh token: user id is required")
	}
	if session.SessionMaxAge < 0 {
		return "", fmt.Errorf("create refresh token: negative session lifetime")
	}
	userID := session.Id
	var maxSeconds any
	if maxAge := session.SessionMaxAge; maxAge > 0 {
		seconds := maxAge / time.Second
		if maxAge%time.Second != 0 {
			seconds++
		}
		maxSeconds = int64(seconds)
	}
	if err := s.checkSignInNetwork(userID, device.ClientIP); err != nil {
		return "", err
	}
	deviceHash := deviceHashOf(device.DeviceSecret)
	priorSessions, knownDevice := false, false
	if config.Config().NotifyNewDeviceSignin {
		prior, known, lookupErr := s.deviceSeen(userID, deviceHash)
		if lookupErr != nil {
			if s.Journal != nil {
				s.Journal.Error(fmt.Sprintf("user: device lookup for user %d: %v", userID, lookupErr))
			}
		} else {
			priorSessions, knownDevice = prior, known
		}
	}
	ctx := s.ctx()
	raw, err := generateRandomToken(48)
	if err != nil {
		return "", err
	}
	tx, err := s.database.BeginTx(ctx, localUserTxQueries)
	if err != nil {
		return "", fmt.Errorf("create refresh token: begin transaction: %w", err)
	}
	sessionID := tx.GenID()
	committed := false
	defer func() {
		if !committed {
			_ = data.RollbackDetached(tx)
		}
	}()
	maxSessions := config.Config().MaxSessionsPerUser
	if err := guard.Lock(ctx, tx, "user_sessions:"+strconv.Itoa(userID)); err != nil {
		return "", fmt.Errorf("create refresh token: lock: %w", err)
	}
	// Enforce single-device policy: if the bit is set on user_account, this
	// revokes every prior active refresh token for the user before we issue
	// a new one. Both writes commit together, so an insert failure cannot
	// leave a single-device user logged out everywhere.
	if _, err := tx.Query(ctx, qRevokePriorOnSingleDevicePolicy, userID, userID); err != nil {
		return "", fmt.Errorf("create refresh token: revoke prior tokens: %w", err)
	}
	if _, err := tx.Query(ctx, qInsertRefreshToken, userID, sha256Hex(raw), refreshTokenExpiry(), nil, nullIfEmpty(session.SignInMethod), maxSeconds,
		sessionID, nullIfEmpty(common.TruncateRunes(device.UserAgent, maxUserAgentLen)), nullIfEmpty(device.ClientIP), nullIfEmpty(deviceHash),
		session.TwoFactorVerifiedAt); err != nil {
		return "", fmt.Errorf("create refresh token: insert: %w", err)
	}
	if maxSessions > 0 {
		if _, err := tx.Query(ctx, qRevokeSessionsOverCap, userID, userID, maxSessions); err != nil {
			return "", fmt.Errorf("create refresh token: end sessions over the cap: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("create refresh token: commit: %w", err)
	}
	committed = true
	session.SessionID = sessionID
	if priorSessions && !knownDevice {
		s.notifyNewDevice(session, device)
	}
	return raw, nil
}

// RegisterDeviceToken activates token for userID and deactivates it for
// every other account. Idempotent.
func (s *LocalUserService) RegisterDeviceToken(userID int, platform, token, appVersion, deviceModel string) error {
	if userID <= 0 || token == "" {
		return fmt.Errorf("register device: user id and token are required")
	}
	_, err := s.queryService.Query(s.ctx(), qInsertDeviceToken,
		token, userID, userID, platform, token, nullIfEmpty(appVersion), nullIfEmpty(deviceModel))
	return err
}

// RevokeDeviceToken marks a specific (user, token) pair inactive. Used on
// explicit logout. Push providers also mark tokens inactive autonomously
// when FCM reports them stale (see service/push/fcm.go).
func (s *LocalUserService) RevokeDeviceToken(userID int, token string) error {
	if userID <= 0 || token == "" {
		return fmt.Errorf("revoke device: user id and token are required")
	}
	_, err := s.queryService.Query(s.ctx(), qDeactivateDeviceToken, userID, token)
	return err
}

// ListActiveDeviceTokens returns every active device row for a user.
// Used by PushProvider implementations to fan out notifications.
func (s *LocalUserService) ListActiveDeviceTokens(userID int) ([]model.DeviceToken, error) {
	res, err := s.queryService.Query(s.ctx(), qGetActiveDeviceTokensForUser, userID)
	if err != nil {
		return nil, err
	}
	tokens := make([]model.DeviceToken, 0, len(res.Rows))
	for _, row := range res.Rows {
		tokens = append(tokens, model.DeviceToken{
			ID:          common.AsInt64(row[0]),
			UserID:      userID,
			Platform:    common.AsString(row[1]),
			Token:       common.AsString(row[2]),
			AppVersion:  common.AsString(row[3]),
			DeviceModel: common.AsString(row[4]),
			IsActive:    true,
			CreatedAt:   common.AsString(row[5]),
			LastSeenAt:  common.AsString(row[6]),
		})
	}
	return tokens, nil
}

// SetSingleDevicePolicy flips the per-user single_device_session bit.
// When on, CreateRefreshToken revokes every prior refresh token before
// issuing a new one — the user ends up logged in on exactly the device
// that most recently authenticated.
func (s *LocalUserService) SetSingleDevicePolicy(userID int, on bool) error {
	_, err := s.queryService.Query(s.ctx(), qSetSingleDevicePolicy, on, userID)
	return err
}

// ValidateRefreshToken accepts a presented refresh token, looks up
// the row by its SHA-256 hash, and (P1-02) ROTATES the token on use:
// the presented token is revoked and a fresh one is issued in the
// same call. Callers must replace their stored refresh-token value
// with NewRefreshToken on the returned session — sticking with the
// old token will fail on the next refresh.
//
// Rotation limits replay of a long-lived stolen token: after either holder
// rotates it, the other holder cannot reuse the presented value. The partner's
// sign-in networks must admit device.ClientIP.
func (s *LocalUserService) ValidateRefreshToken(token string, device SessionDevice) (*model.UserSession, error) {
	if token == "" {
		return nil, ErrInvalidRefreshToken
	}
	ctx := s.ctx()
	hash := sha256Hex(token)
	rotated, err := generateRandomToken(48)
	if err != nil {
		return nil, fmt.Errorf("rotate refresh token: %w", err)
	}
	tx, err := s.database.BeginTx(ctx, LocalUserQueries)
	if err != nil {
		return nil, fmt.Errorf("rotate refresh token: begin transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = data.RollbackDetached(tx)
		}
	}()
	res, err := tx.Query(ctx, qGetRefreshToken, hash)
	if err != nil {
		return nil, fmt.Errorf("rotate refresh token: lookup: %w", err)
	}
	if len(res.Rows) == 0 {
		return nil, ErrInvalidRefreshToken
	}
	row := res.Rows[0]
	userID := int(common.AsInt64(row[0]))
	// A locked, expired or deleted account must not renew its session.
	lastAttempt, _ := row[8].(time.Time)
	if err := s.checkAccountStatus(userID, common.AsString(row[4]), lastAttempt); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRefreshToken, err)
	}
	method := common.AsString(row[10])
	partnerID, _ := common.AsInt64OK(row[6])
	policies, err := s.EffectivePolicies(partnerID)
	if err != nil {
		return nil, fmt.Errorf("rotate refresh token: policies: %w", err)
	}
	age := common.AsInt64(row[11])
	if hours := policies[PolicySessionMaxHours]; hours > 0 && age >= int64(hours)*3600 {
		return nil, fmt.Errorf("%w: session exceeded %s", ErrInvalidRefreshToken, PolicySessionMaxHours)
	}
	if limit, ok := common.AsInt64OK(row[12]); ok && limit > 0 && age >= limit {
		return nil, fmt.Errorf("%w: session exceeded its sign-in lifetime", ErrInvalidRefreshToken)
	}
	// A session ends when SSO_REQUIRED no longer admits the way it signed in.
	if !ssoAdmits(policies[PolicySSORequired], method) {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRefreshToken, ErrSSORequired)
	}
	if err := s.checkSignInNetwork(userID, device.ClientIP); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRefreshToken, err)
	}
	session := &model.UserSession{
		Id:                  userID,
		SignInMethod:        method,
		FirstName:           common.AsString(row[1]),
		LastName:            common.AsString(row[2]),
		Email:               common.AsString(row[3]),
		Status:              common.AsString(row[4]),
		TwoFactorEnabled:    common.AsBool(row[5]),
		PartnerId:           common.AsInt64(row[6]),
		PhoneNumber:         common.AsString(row[7]),
		SessionID:           common.AsInt64(row[13]),
		TwoFactorVerifiedAt: common.AsInt64(row[15]),
		Issuer:              s.Issuer,
		ExpiresAt:           time.Now().Add(sessionTimeout()).Unix(),
		IssuedAt:            time.Now().Unix(),
	}

	// The lookup locks the presented row. Inserting the replacement and
	// revoking the old token in the same transaction makes concurrent reuse
	// deterministic: only one caller can rotate a token successfully.
	rotatedHash := sha256Hex(rotated)
	if _, err := tx.Query(ctx, qInsertRefreshToken, userID, rotatedHash, refreshTokenExpiry(), row[9], nullIfEmpty(method), row[12],
		row[13], nullIfEmpty(common.TruncateRunes(device.UserAgent, maxUserAgentLen)), nullIfEmpty(device.ClientIP), row[14], row[15]); err != nil {
		return nil, fmt.Errorf("rotate refresh token: %w", err)
	}
	if _, err := tx.Query(ctx, qRevokeRefreshToken, hash); err != nil {
		return nil, fmt.Errorf("rotate refresh token: revoke: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("rotate refresh token: commit: %w", err)
	}
	committed = true
	session.NewRefreshToken = rotated
	return session, nil
}

func (s *LocalUserService) RevokeRefreshToken(token string) error {
	hash := sha256Hex(token)
	_, err := s.queryService.Query(s.ctx(), qRevokeRefreshToken, hash)
	return err
}

// --- 2FA (TOTP) ---

// Setup2FA issues an authenticator secret that stays pending until Confirm2FA;
// an active authenticator keeps working meanwhile.
func (s *LocalUserService) Setup2FA(userID int) (string, string, error) {
	ctx := s.ctx()
	res, err := s.queryService.Query(ctx, qGet2FASecret, userID)
	if err != nil {
		return "", "", err
	}
	if len(res.Rows) == 0 {
		return "", "", fmt.Errorf("user not found")
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: s.Issuer, AccountName: common.AsString(res.Rows[0][3])})
	if err != nil {
		return "", "", fmt.Errorf("failed to generate TOTP key: %w", err)
	}
	if _, err := s.queryService.Query(ctx, qSet2FAPending, key.Secret(), userID); err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// Confirm2FA activates the pending secret on a current code of it, replaces
// the backup codes and ends every session but keepSession. A wrong code
// returns no codes and no error.
func (s *LocalUserService) Confirm2FA(userID int, keepSession int64, code string) ([]string, error) {
	ctx := s.ctx()
	res, err := s.queryService.Query(ctx, qGet2FASecret, userID)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, fmt.Errorf("user not found")
	}
	pending := common.AsString(res.Rows[0][8])
	if pending == "" {
		return nil, ErrTwoFactorNotSetUp
	}
	step, ok := matchTOTPStep(code, pending, time.Now())
	if !ok {
		return nil, nil
	}
	codes, stored, err := newBackupCodes()
	if err != nil {
		return nil, err
	}
	activated, err := s.queryService.Query(ctx, qActivate2FA, stored, step, userID, pending)
	if err != nil {
		return nil, err
	}
	if len(activated.Rows) == 0 {
		return nil, ErrTwoFactorNotSetUp
	}
	if _, err := s.queryService.Query(ctx, qRevokeOtherSessions, userID, keepSession); err != nil {
		return nil, fmt.Errorf("end other sessions: %w", err)
	}
	return codes, nil
}

// newBackupCodes returns ten single-use codes and their stored form.
func newBackupCodes() ([]string, string, error) {
	codes := make([]string, 10)
	hashed := make([]string, len(codes))
	for i := range codes {
		var err error
		if codes[i], err = generateRandomCode(8); err != nil {
			return nil, "", err
		}
		if hashed[i], err = hashBackupCode(codes[i]); err != nil {
			return nil, "", err
		}
	}
	return codes, strings.Join(hashed, "|"), nil
}

// MarkSecondFactor records that the session passed a second factor now.
func (s *LocalUserService) MarkSecondFactor(session *model.UserSession) error {
	res, err := s.queryService.Query(s.ctx(), qMarkSecondFactor, session.Id, session.SessionID)
	if err != nil {
		return err
	}
	if len(res.Rows) == 0 {
		return ErrSessionNotFound
	}
	session.TwoFactorVerifiedAt = common.AsInt64(res.Rows[0][0])
	return nil
}

// Verify2FA validates a TOTP code against the user's stored secret and
// also enforces a brute-force cap shared with the password-login path:
// every wrong code increments user_account.login_attempts; once the
// password-policy MaxAttempts threshold is hit, the account is flipped to
// self-locked status and further verifications are refused. Successful
// codes reset the counter.
func (s *LocalUserService) Verify2FA(userID int, code string) (bool, error) {
	ctx := s.ctx()
	// Single round-trip (v0.4.4 perf): qGet2FASecret returns the
	// 2FA secret AND the lockout-status columns this method needs
	// to gate the verify path, replacing the previous
	// qGet2FASecret + qUserById pair.
	res, err := s.queryService.Query(ctx, qGet2FASecret, userID)
	if err != nil {
		return false, err
	}
	if len(res.Rows) == 0 {
		return false, fmt.Errorf("user not found")
	}
	row := res.Rows[0]
	secret := common.AsString(row[0])
	if secret == "" {
		return false, ErrTwoFactorNotSetUp
	}
	uStatus := common.AsString(row[4])
	lastAttempt, _ := row[6].(time.Time)
	lastStep := common.AsInt64(row[7])
	if err := s.checkAccountStatus(userID, uStatus, lastAttempt); err != nil {
		return false, err
	}

	step, ok := matchTOTPStep(code, secret, time.Now())
	if !ok {
		// Atomic increment via UPDATE … RETURNING (MAJOR 8) so two
		// parallel failed verifies can't both observe `attempts == n`
		// and both write `n+1`.
		newAttempts, _ := s.bumpLoginAttempts(userID, "2fa-attempts-exceeded")
		if policy, policyErr := s.policyFor(userID); policyErr != nil || newAttempts >= policy.MaxAttempts {
			return false, fmt.Errorf("%w: too many failed 2FA attempts", ErrAccountUnavailable)
		}
		return false, nil
	}
	// Replay guard: a code's timestep must advance past the last consumed one,
	// so the same code can't be reused within its ~90s validity window. The
	// conditional UPDATE (twofa_last_step < step) also makes two concurrent
	// verifies of the same code race to a single winner.
	if step <= lastStep {
		return false, ErrTwoFactorCodeUsed
	}
	upd, err := s.queryService.Query(ctx, qSet2FALastStep, step, userID, step)
	if err != nil {
		return false, err
	}
	if upd == nil || len(upd.Rows) == 0 {
		return false, ErrTwoFactorCodeUsed
	}

	// Success: clear the counter so a partially-failed sequence doesn't
	// haunt later sign-ins.
	_, _ = s.queryService.Query(ctx, qSetLastLogin, time.Now(), userID)
	return true, nil
}

// matchTOTPStep validates code against secret allowing ±1 period skew and
// returns the matched 30s timestep, used to prevent replay.
func matchTOTPStep(code, secret string, now time.Time) (int64, bool) {
	const period = 30
	for _, delta := range []int64{0, -1, 1} {
		t := now.Add(time.Duration(delta*period) * time.Second)
		if valid, _ := totp.ValidateCustom(code, secret, t, totp.ValidateOpts{
			Period:    period,
			Skew:      0,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		}); valid {
			return t.Unix() / period, true
		}
	}
	return 0, false
}

// Disable2FA removes the authenticator and its backup codes and ends every
// session but keepSession.
func (s *LocalUserService) Disable2FA(userID int, keepSession int64) error {
	ctx := s.ctx()
	if _, err := s.queryService.Query(ctx, qDisable2FA, userID); err != nil {
		return err
	}
	_, err := s.queryService.Query(ctx, qRevokeOtherSessions, userID, keepSession)
	return err
}

// Reset2FA removes the second factor of another account, ends its sessions
// and records actorID and reason.
func (s *LocalUserService) Reset2FA(actorID, userID int, reason string) error {
	switch {
	case actorID <= 0 || userID <= 0:
		return model.NewBadRequest("id is required")
	case actorID == userID:
		return ErrSelfAction
	case utf8.RuneCountInString(reason) > MaxHistoryReason:
		return ErrReasonTooLong
	}
	lock := s.tokenCutoffLock(userID)
	lock.Lock()
	defer lock.Unlock()
	ctx := s.ctx()
	err := data.InTx(ctx, s.database, LocalUserQueries, func(tx port.TxQueryService) error {
		res, err := tx.Query(ctx, qDisable2FA, userID)
		if err != nil {
			return err
		}
		if len(res.Rows) == 0 {
			return ErrAccountState
		}
		if _, err := tx.Query(ctx, qAddUserActivity, userID, time.Now(), UserActivityTwoFactorReset, res.Rows[0][0], reason, "", actorID); err != nil {
			return err
		}
		return s.revokeTokensTx(ctx, tx, userID)
	})
	if err != nil {
		return err
	}
	return s.revokedTokens(ctx, userID)
}

// VerifyBackupCode validates a one-shot 2FA backup code, atomically
// consuming it on success. Atomicity matters: two parallel verifications
// of the same code must NOT both succeed. The consume step uses a
// conditional UPDATE keyed on the still-current backup-codes string so
// the loser of a race writes nothing and reports failure to the caller.
//
// A failed verification increments login_attempts (shared with the 2FA
// and password-login paths) so backup codes — which are individually
// brute-forceable through their fixed alphabet — can't be enumerated
// against a stable user_id.
func (s *LocalUserService) VerifyBackupCode(userID int, code string) (bool, error) {
	ctx := s.ctx()
	// Single round-trip (v0.4.4 perf): qGet2FASecret returns the
	// stored backup-codes string AND the lockout-status columns
	// this method needs, replacing the previous two-query path.
	res, err := s.queryService.Query(ctx, qGet2FASecret, userID)
	if err != nil {
		return false, err
	}
	if len(res.Rows) == 0 {
		return false, fmt.Errorf("user not found")
	}
	row := res.Rows[0]

	uStatus := common.AsString(row[4])
	lastAttempt, _ := row[6].(time.Time)
	if err := s.checkAccountStatus(userID, uStatus, lastAttempt); err != nil {
		return false, err
	}

	codesStr := common.AsString(row[2])
	if codesStr == "" {
		return false, nil
	}
	secret := common.AsString(row[0])
	// Salted-SHA-256 verify (v0.4.3 perf). Worst-case 10 × O(microseconds)
	// instead of 10 × O(250ms) bcrypt-12 — a legitimate user with a
	// typo'd code no longer waits ~2.5s for the failure. Each code's
	// per-row salt prevents rainbow tables across the encoded set.
	codes := strings.Split(codesStr, "|")
	matchIdx := -1
	for i, hashedCode := range codes {
		if verifyBackupCodeHash(hashedCode, code) {
			matchIdx = i
			break
		}
	}
	if matchIdx < 0 {
		newAttempts, _ := s.bumpLoginAttempts(userID, "backup-code-attempts-exceeded")
		if policy, policyErr := s.policyFor(userID); policyErr != nil || newAttempts >= policy.MaxAttempts {
			return false, fmt.Errorf("%w: too many failed backup code attempts", ErrAccountUnavailable)
		}
		return false, nil
	}

	// Atomic consume: rebuild the joined string without the matched code
	// and write it back ONLY if the column still holds the expected
	// pre-consume value. Two parallel verifications of the same code each
	// see codesStr; only the first UPDATE flips the row, the second
	// affects zero rows and we treat that as failure.
	remaining := make([]string, 0, len(codes)-1)
	remaining = append(remaining, codes[:matchIdx]...)
	remaining = append(remaining, codes[matchIdx+1:]...)
	newCodes := strings.Join(remaining, "|")

	updateRes, err := s.queryService.Query(ctx, qConsumeBackupCode, secret, newCodes, userID, codesStr)
	if err != nil {
		return false, err
	}
	if updateRes != nil && len(updateRes.Rows) == 0 {
		// Another verifier consumed the code first.
		return false, nil
	}
	_, _ = s.queryService.Query(ctx, qSetLastLogin, time.Now(), userID)
	return true, nil
}

// --- Login Token ---

// CreateLoginToken issues a single-use login token bound to the userID.
// The returned string has the shape "<userID>-<8digit>" — both halves are
// required by ValidateLoginToken so two pending tokens with the same
// 8-digit confirmation cannot collide across users. Token lifetime is
// 5 minutes (enforced by the SELECT query); after MaxLoginTokenAttempts
// failed confirmations the row is marked expired.
// CreateLoginToken issues the short-lived token between a first factor and
// its 2FA step, remembering the sign-in method the first factor used.
func (s *LocalUserService) CreateLoginToken(userID int, signInMethod string) (string, error) {
	if userID <= 0 {
		return "", fmt.Errorf("login token: user id is required")
	}
	confirmBig, err := crand.Int(crand.Reader, big.NewInt(90000000))
	if err != nil {
		return "", fmt.Errorf("login token: rng: %w", err)
	}
	confirmation := int(confirmBig.Int64()) + 10000000
	res, err := s.queryService.Query(s.ctx(), qGet2FASecret, userID)
	if err != nil {
		return "", err
	}
	if len(res.Rows) == 0 {
		return "", fmt.Errorf("user not found")
	}
	email := common.AsString(res.Rows[0][3])
	if _, err := s.queryService.Query(s.ctx(), qInsertLoginToken, email, confirmation, loginTokenPayload+signInMethod, int64(userID)); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%d", userID, confirmation), nil
}

// ValidateLoginToken parses the "<userID>-<confirmation>" string, verifies
// against a pending row whose user_id and confirmation both match, and
// consumes the row on success. On mismatch the per-user attempts counter
// is incremented; after MaxLoginTokenAttempts the pending row is marked
// expired so the caller cannot keep retrying.
func (s *LocalUserService) ValidateLoginToken(token string) (int, string, error) {
	userID, method, err := s.validateLoginToken(token)
	if err == nil && method == "" {
		method = SignInPassword // a token issued before methods were recorded
	}
	return userID, method, err
}

const loginTokenPayload = "LOGIN"

func (s *LocalUserService) validateLoginToken(token string) (int, string, error) {
	userID, confirmation, err := parseLoginToken(token)
	if err != nil {
		return 0, "", fmt.Errorf("invalid login token format")
	}
	ctx := s.ctx()
	res, err := s.queryService.Query(ctx, qGetLoginToken, int64(userID), confirmation)
	if err != nil {
		return 0, "", err
	}
	if len(res.Rows) == 0 {
		// (userID, confirmation) didn't match a pending row. Use the
		// atomic bump query to detect whether the user_id has any
		// pending LOGIN row at all in a single round-trip:
		//   - zero rows returned → no pending token for this user;
		//     don't burn an increment against a stranger (MAJOR 9).
		//   - one row returned → there is a pending token; the
		//     attempt counter just advanced. If it crossed the cap,
		//     expire the row so subsequent guesses can't keep
		//     probing.
		bumpRes, _ := s.queryService.Query(ctx, qIncrementLoginAttempts, int64(userID))
		if bumpRes != nil && len(bumpRes.Rows) > 0 {
			if newAttempts := int(common.AsInt32(bumpRes.Rows[0][0])); newAttempts >= MaxLoginTokenAttempts {
				_, _ = s.queryService.Query(ctx, qExpireLoginToken, int64(userID))
			}
		}
		return 0, "", fmt.Errorf("invalid or expired login token")
	}
	attempts := int(common.AsInt32(res.Rows[0][1]))
	if attempts >= MaxLoginTokenAttempts {
		_, _ = s.queryService.Query(ctx, qExpireLoginToken, int64(userID))
		return 0, "", fmt.Errorf("invalid or expired login token")
	}
	// Row exists for (userID, confirmation) and attempts is below the cap —
	// the token is valid. Consume the row and return the userID. The
	// previous implementation re-resolved by email here; that round-trip is
	// unnecessary because user_registration.user_id is FK-constrained to
	// user_account.id, and a mid-flight email change would otherwise cause
	// a stale token to resolve to whoever owns the email NOW.
	_, _ = s.queryService.Query(ctx, qDeleteLoginToken, int64(userID))
	return userID, strings.TrimPrefix(common.AsString(res.Rows[0][2]), loginTokenPayload), nil
}

// parseLoginToken splits a "<userID>-<confirmation>" token string into its
// two integer halves. Rejects whitespace, sign characters, and trailing
// garbage so an attacker cannot smuggle alternate parses.
func parseLoginToken(token string) (userID, confirmation int, err error) {
	dash := strings.IndexByte(token, '-')
	if dash <= 0 || dash >= len(token)-1 {
		return 0, 0, fmt.Errorf("malformed login token")
	}
	uid, err := strconv.Atoi(token[:dash])
	if err != nil || uid <= 0 {
		return 0, 0, fmt.Errorf("malformed login token")
	}
	conf, err := strconv.Atoi(token[dash+1:])
	if err != nil || conf <= 0 {
		return 0, 0, fmt.Errorf("malformed login token")
	}
	return uid, conf, nil
}

// --- Trusted Devices ---

// RegisterTrustedDevice mints a 32-byte random secret, stores its hex
// SHA256, and returns the raw secret for the caller to set as an
// HttpOnly cookie. The DB never sees the plaintext.
func (s *LocalUserService) RegisterTrustedDevice(userID int, name string) (string, error) {
	raw := make([]byte, 32)
	if _, err := crand.Read(raw); err != nil {
		return "", fmt.Errorf("register trusted device: %w", err)
	}
	secret := hex.EncodeToString(raw)
	_, err := s.queryService.Query(s.ctx(), qInsertTrustedDevice, userID, hashDeviceSecret(secret), name)
	if err != nil {
		return "", err
	}
	return secret, nil
}

// IsTrustedDevice hashes secret and constant-time-compares against each
// active row for userID. Empty secret short-circuits to false.
func (s *LocalUserService) IsTrustedDevice(userID int, secret string) (bool, error) {
	if secret == "" {
		return false, nil
	}
	candidate := hashDeviceSecret(secret)
	res, err := s.queryService.Query(s.ctx(), qGetTrustedDevices, userID)
	if err != nil {
		return false, err
	}
	for _, row := range res.Rows {
		stored := common.AsString(row[2])
		if subtle.ConstantTimeCompare([]byte(stored), []byte(candidate)) == 1 {
			_, _ = s.queryService.Query(s.ctx(), qUpdateDeviceLastSeen, userID, stored)
			return true, nil
		}
	}
	return false, nil
}

func (s *LocalUserService) GetTrustedDevices(userID int) ([]TrustedDevice, error) {
	res, err := s.queryService.Query(s.ctx(), qGetTrustedDevices, userID)
	if err != nil {
		return nil, err
	}
	devices := make([]TrustedDevice, len(res.Rows))
	for i, row := range res.Rows {
		devices[i] = TrustedDevice{
			ID:         common.AsInt64(row[0]),
			Name:       common.AsString(row[1]),
			LastUsedAt: common.AsString(row[3]),
			CreatedAt:  common.AsString(row[4]),
		}
	}
	return devices, nil
}

func hashDeviceSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func (s *LocalUserService) RevokeTrustedDevice(userID int, deviceID int64) error {
	_, err := s.queryService.Query(s.ctx(), qRevokeTrustedDevice, deviceID, userID)
	if err != nil {
		return err
	}
	// Device revocation implies the user wants the stolen/lost device out.
	// Drop its refresh token too — the device_id isn't recorded on the
	// refresh_token row, so revoke all and let the user re-auth on trusted devices.
	s.revokeAllRefreshTokens(userID)
	return nil
}

// --- OTP Authentication ---

func (s *LocalUserService) GetUserByPhone(phone string) (*model.UserSession, error) {
	res, err := s.queryService.Query(s.ctx(), qUserByPhone, phone)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, ErrNoAccount
	}
	row := res.Rows[0]
	session := s.newSession(
		int(common.AsInt64(row[0])),
		common.AsString(row[1]),
		common.AsString(row[2]),
		common.AsString(row[3]),
		common.AsString(row[6]),
		"local",
	)
	session.PhoneNumber = common.AsString(row[4])
	session.Language = common.AsString(row[5])
	session.PartnerId = common.AsInt64(row[7])
	return session, nil
}

func (s *LocalUserService) GenerateOTP(userId int, purpose string) (string, error) {
	otp, err := NewOTPCode()
	if err != nil {
		return "", err
	}
	if _, err = s.queryService.Query(s.ctx(), qGenerateOTP, userId, otp, purpose, config.Config().OTPTTLSeconds); err != nil {
		return "", err
	}
	return otp, nil
}

// VerifyOTP checks a code in constant time. Each attempt is claimed under the
// cap before comparing and a match deletes the row, both atomically, so
// concurrent requests can neither exceed the cap nor reuse a code.
func (s *LocalUserService) VerifyOTP(userId int, purpose, code string) error {
	ctx := s.ctx()
	res, err := s.queryService.Query(ctx, qVerifyOTP, userId, purpose)
	if err != nil || len(res.Rows) == 0 {
		return fmt.Errorf("no active OTP")
	}
	otpID := common.AsInt64(res.Rows[0][0])
	storedCode := common.AsString(res.Rows[0][1])
	policy, err := s.policyFor(userId)
	if err != nil {
		return err
	}
	cap := policy.MaxAttempts
	if cap <= 0 {
		cap = 5
	}
	claimed, err := s.queryService.Query(ctx, qClaimOTPAttempt, otpID, cap)
	if err != nil {
		return fmt.Errorf("claim OTP attempt: %w", err)
	}
	if claimed == nil || len(claimed.Rows) == 0 {
		return fmt.Errorf("max attempts exceeded")
	}
	if subtle.ConstantTimeCompare([]byte(storedCode), []byte(code)) != 1 {
		return fmt.Errorf("invalid OTP")
	}
	consumed, err := s.queryService.Query(ctx, qConsumeOTPByID, otpID, code)
	if err != nil {
		return fmt.Errorf("consume OTP: %w", err)
	}
	if consumed == nil || len(consumed.Rows) == 0 {
		return fmt.Errorf("invalid OTP")
	}
	return nil
}

func (s *LocalUserService) IncrementOTPAttempts(userId int) error {
	_, err := s.queryService.Query(s.ctx(), qIncrementOTP, userId, userId)
	return err
}

func (s *LocalUserService) ClearOTP(userId int) error {
	_, err := s.queryService.Query(s.ctx(), qClearOTP, userId)
	return err
}

func (s *LocalUserService) UpdateProfile(userID int, firstName, lastName, locale string) error {
	_, err := s.queryService.Query(s.ctx(), qUpdateProfile, firstName, lastName, locale, userID)
	if err != nil {
		return err
	}
	return s.AddUserHistory(userID, 0, "", UserActivityProfile, "A", "")
}

// CreateContactChange mints a confirmation code for an email/phone change,
// binds it to (userID, newValue) in user_registration, and returns the code
// for the caller to deliver to that new address/number. Rejects a value
// already in use by another account. channel is "email" or "phone".
func (s *LocalUserService) CreateContactChange(userID int, channel, newValue string) (int, error) {
	switch channel {
	case "email":
		newValue = normalizeEmail(newValue)
		if u, _ := s.GetUserByEmail(newValue); u != nil && u.Id != userID {
			return 0, fmt.Errorf("email already in use")
		}
	case "phone":
		n, err := normalizePhone(newValue, "")
		if err != nil {
			return 0, fmt.Errorf("phone: %w", err)
		}
		newValue = n
		if u, _ := s.GetUserByPhone(newValue); u != nil && u.Id != userID {
			return 0, fmt.Errorf("phone already in use")
		}
	default:
		return 0, fmt.Errorf("unknown contact channel %q", channel)
	}
	code, err := generateConfirmationCode()
	if err != nil {
		return 0, err
	}
	if _, err := s.queryService.Query(s.ctx(), qAddContactChange, newValue, code, channel, userID); err != nil {
		return 0, err
	}
	return code, nil
}

// ConfirmContactChange validates the code against the pending row for
// (userID, newValue) — TTL- and attempt-capped, same posture as the
// registration/password-reset confirmation — then applies the change.
func (s *LocalUserService) ConfirmContactChange(userID int, channel, newValue string, code int) error {
	ctx := s.ctx()
	switch channel {
	case "email":
		newValue = normalizeEmail(newValue)
	case "phone":
		n, err := normalizePhone(newValue, "")
		if err != nil {
			return fmt.Errorf("phone: %w", err)
		}
		newValue = n
	}
	cutoff := time.Now().Add(-config.Config().RegistrationConfirmationTTL)
	res, err := s.queryService.Query(ctx, qGetContactChange, newValue, userID, cutoff)
	if err != nil {
		return err
	}
	if len(res.Rows) == 0 {
		return fmt.Errorf("invalid or expired confirmation")
	}
	expected := int(common.AsInt32(res.Rows[0][0]))
	payload := common.AsString(res.Rows[0][1])
	attempts := int(common.AsInt32(res.Rows[0][2]))
	if attempts >= config.Config().MaxRegistrationAttempts {
		_, _ = s.queryService.Query(ctx, qExpireContactChange, newValue, userID)
		return fmt.Errorf("invalid or expired confirmation")
	}
	if payload != channel || expected != code {
		_, _ = s.queryService.Query(ctx, qBumpContactChange, newValue, userID)
		return fmt.Errorf("invalid or expired confirmation")
	}
	applyQuery := qSetUserEmail
	if channel == "phone" {
		applyQuery = qSetUserPhone
	}
	if _, err := s.queryService.Query(ctx, applyQuery, newValue, userID); err != nil {
		return err
	}
	_, _ = s.queryService.Query(ctx, qConfirmContactChange, newValue, userID)
	return s.AddUserHistory(userID, 0, "", UserActivityContact, "A", channel)
}

// newSession builds a UserSession with Issuer/IssuedAt/ExpiresAt consistently
// populated so CreateJWT downstream emits a well-formed token.
func (s *LocalUserService) newSession(id int, firstName, lastName, email, status, provider string) *model.UserSession {
	now := time.Now()
	return &model.UserSession{
		Id:        id,
		Subject:   firstName + " " + lastName,
		Issuer:    s.Issuer,
		FirstName: firstName,
		LastName:  lastName,
		Email:     email,
		Status:    status,
		Provider:  provider,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(sessionTimeout()).Unix(),
	}
}

// --- Social Login ---

// getUserByExternalIdentity returns the issuer-and-subject-linked account.
func (s *LocalUserService) getUserByExternalIdentity(issuer, subject, provider string) (*model.UserSession, error) {
	res, err := s.queryService.Query(s.ctx(), qUserByExternalIdentity, issuer, subject)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, nil
	}
	row := res.Rows[0]
	lastAttempt, _ := row[8].(time.Time)
	if err := s.checkAccountStatus(int(common.AsInt64(row[0])), common.AsString(row[6]), lastAttempt); err != nil {
		return nil, err
	}
	session := s.newSession(
		int(common.AsInt64(row[0])),
		common.AsString(row[1]),
		common.AsString(row[2]),
		common.AsString(row[3]),
		common.AsString(row[6]),
		provider,
	)
	session.PhoneNumber = common.AsString(row[4])
	session.Language = common.AsString(row[5])
	session.PartnerId = common.AsInt64(row[7])
	return session, nil
}

func (s *LocalUserService) createUserFromSocial(id ExternalIdentity) (*model.UserSession, error) {
	ctx := s.ctx()
	tx, err := s.database.BeginTx(ctx, LocalUserQueries)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = data.RollbackDetached(tx)
		}
	}()
	userId, email, err := s.insertIdentityAccount(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	committed = true

	s.AddUserHistory(userId, 0, "", UserActivityCreate, "A", "social:"+id.Provider)
	session := s.newSession(userId, id.FirstName, id.LastName, email, UserStatusActive, id.Provider)
	session.PhoneNumber = id.Phone
	return session, nil
}

// CreateIdentityAccountTx creates and links the account of a verified identity
// in the caller's transaction, which must implement port.TxQueryCatalog. An
// identity or email that already has an account returns ErrAccountExists.
func (s *LocalUserService) CreateIdentityAccountTx(ctx context.Context, tx port.TxQueryService, id ExternalIdentity) (*model.UserSession, error) {
	if err := id.validate(); err != nil {
		return nil, err
	}
	catalog, ok := tx.(port.TxQueryCatalog)
	if !ok {
		return nil, errors.New("user: the transaction cannot bind the user query catalog")
	}
	q := catalog.QueryService("user.local", LocalUserQueries)
	res, err := q.Query(ctx, qUserByExternalIdentity, id.Issuer, id.Subject)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) > 0 {
		return nil, ErrAccountExists
	}
	if email := normalizeEmail(id.Email); email != "" {
		if res, err = q.Query(ctx, qUserIDByEmail, email); err != nil {
			return nil, err
		}
		if len(res.Rows) > 0 {
			return nil, ErrAccountExists
		}
	}
	userID, email, err := s.insertIdentityAccount(ctx, q, id)
	if errors.Is(err, ErrDuplicateEmail) || errors.Is(err, ErrIdentityLinked) {
		return nil, ErrAccountExists
	}
	if err != nil {
		return nil, err
	}
	if _, err := q.Query(ctx, qAddUserActivity, userID, time.Now(), UserActivityCreate, "A", "social:"+id.Provider, "", nil); err != nil {
		return nil, err
	}
	session := s.newSession(userID, id.FirstName, id.LastName, email, UserStatusActive, id.Provider)
	session.PhoneNumber = id.Phone
	return session, nil
}

// RecordSignupConsent records the consents given at signup. It does nothing
// without a ConsentService or consents.
func (s *LocalUserService) RecordSignupConsent(userID int, email string, sc *SignupConsent) error {
	if s.ConsentService == nil || sc == nil || len(sc.Consents) == 0 {
		return nil
	}
	return s.recordSignupConsent(userID, email, sc)
}

// insertIdentityAccount inserts an identity's account and link, storing only
// an email Google or Apple verified, and returns the id and stored email.
func (s *LocalUserService) insertIdentityAccount(ctx context.Context, q port.QueryService, id ExternalIdentity) (int, string, error) {
	email := ""
	if id.emailTrusted() {
		email = normalizeEmail(id.Email)
	}
	username := email
	if username == "" {
		username = id.Provider + "-" + id.Subject
	}
	userID, err := s.insertUserAccount(ctx, q, id.FirstName, id.LastName, email, id.Phone, username)
	if err != nil {
		return 0, "", err
	}
	if _, err := q.Query(ctx, qLinkExternalIdentity, userID, id.Provider, id.Issuer, id.Subject, common.NullIfEmpty(id.Grant)); err != nil {
		if pgsql.IsUniqueViolation(err) {
			return 0, "", ErrIdentityLinked
		}
		return 0, "", err
	}
	if email != "" {
		if _, err := q.Query(ctx, qMarkEmailVerified, id.verificationMethod(), userID); err != nil {
			return 0, "", err
		}
	}
	return userID, email, nil
}

// insertUserAccount runs qCreateSocialUser on the given tx and returns the
// new user_account.id. Shared by createUserFromSocial and createUserByPhone
// so both flows write the same INSERT shape (passtext=NULL, status='A').
//
// Empty email and empty phone are bound as SQL NULL so any future UNIQUE
// index on those columns will not collide on the second account that
// happens to lack the value. Email is lowercased defensively in case a
// caller bypasses GetOrCreateUserFromSocial's entry-point normalization.
func (s *LocalUserService) insertUserAccount(ctx context.Context, tx port.QueryService, firstName, lastName, email, phone, username string) (int, error) {
	id := tx.GenID()
	var emailArg, phoneArg any = normalizeEmail(email), phone
	if emailArg == "" {
		emailArg = nil
	}
	if phoneArg == "" {
		phoneArg = nil
	}
	if _, err := tx.Query(ctx, qCreateSocialUser, id, firstName, lastName, emailArg, phoneArg, username); err != nil {
		return 0, classifyUniqueViolation(err)
	}
	return int(id), nil
}

// createUserByPhone INSERTs a new user_account row with phone + optional
// email set, no password, no social-provider row. The user_name column
// is set to the E.164 phone itself — phones are unique so they work as
// auto-handles, and using the phone avoids a synthetic "phone-<e164>"
// string that's redundant with the phone column. Caller must pass an
// already-normalized (E.164) phone; email is stored as-is (caller
// normalizes if needed) — empty email is fine and means "user only
// gave us phone".
func (s *LocalUserService) createUserByPhone(phone, email string) (*model.UserSession, error) {
	ctx := s.ctx()
	tx, err := s.database.BeginTx(ctx, LocalUserQueries)
	if err != nil {
		return nil, err
	}
	userId, err := s.insertUserAccount(ctx, tx, "", "", email, phone, phone)
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.AddUserHistory(userId, 0, "", UserActivityCreate, "A", "phone")
	session := s.newSession(userId, "", "", email, UserStatusActive, "phone")
	session.PhoneNumber = phone
	return session, nil
}

// createUserByEmail INSERTs a new user_account row with email + optional
// phone set, no password, no social-provider row. The user_name column
// is set to the email itself (lowercased) — emails are unique so they
// work as auto-handles, and using the email avoids a synthetic
// "email-foo@bar.com" string that's redundant with the user_email
// column. Caller must pass an already-normalized (lowercased, trimmed)
// email; phone is stored as-is (caller normalizes if needed) — empty
// phone is fine and means "user only gave us email".
func (s *LocalUserService) createUserByEmail(email, phone string) (*model.UserSession, error) {
	ctx := s.ctx()
	tx, err := s.database.BeginTx(ctx, LocalUserQueries)
	if err != nil {
		return nil, err
	}
	userId, err := s.insertUserAccount(ctx, tx, "", "", email, phone, email)
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.AddUserHistory(userId, 0, "", UserActivityCreate, "A", "email")
	session := s.newSession(userId, "", "", email, UserStatusActive, "email")
	if phone != "" {
		session.PhoneNumber = phone
	}
	return session, nil
}

// GetOrCreateUserByEmail is the first-class email-auth entry point —
// the email twin of GetOrCreateUserByPhone. Caller passes the raw email
// (lowercased + trimmed before lookup) plus an optional phone number
// the user supplied alongside the email at signup time. The phone is
// recorded as-is — it's the user's claim, not yet verified; phone
// verification happens later (e.g. on first booking). Empty phone
// means email-only signup.
//
// Returns (session, created, err). When ConsentService is registered
// and signupConsent is non-nil with at least one consent, records
// those events against the newly-created user.
func (s *LocalUserService) GetOrCreateUserByEmail(email, phone string, signupConsent *SignupConsent) (*model.UserSession, bool, error) {
	normalized := normalizeEmail(email)
	if normalized == "" {
		return nil, false, fmt.Errorf("email is required")
	}
	if existing, lookupErr := s.GetUserByEmail(normalized); lookupErr == nil {
		s.AddUserHistory(existing.Id, 0, "", UserActivityLogin, "A", "email")
		return existing, false, nil
	}
	// Drop the secondary phone if it's already claimed by another user —
	// phone is UNIQUE in user_account, so a duplicate would fail the
	// whole insert. Same rationale as the email-collision drop in
	// GetOrCreateUserByPhone: the email is what's being verified here;
	// a stale-or-claimed phone shouldn't deny signup.
	secondaryPhone := strings.TrimSpace(phone)
	if secondaryPhone != "" {
		if existing, _ := s.GetUserByPhone(secondaryPhone); existing != nil {
			secondaryPhone = ""
		}
	}
	fresh, createErr := s.createUserByEmail(normalized, secondaryPhone)
	if createErr != nil {
		return nil, false, createErr
	}
	if s.ConsentService != nil && signupConsent != nil && len(signupConsent.Consents) > 0 {
		if consentErr := s.recordSignupConsent(fresh.Id, normalized, signupConsent); consentErr != nil {
			return fresh, true, fmt.Errorf("user created but consent recording failed: %w", consentErr)
		}
	}
	return fresh, true, nil
}

// GetOrCreateUserByPhone is the first-class phone-auth entry point. Caller
// passes the raw user input plus a default region (e.g. "CA"); the method
// normalizes to E.164 before lookup or insert. The optional `email`
// parameter records a user-supplied email alongside the phone at signup
// — empty means phone-only signup. Email collisions silently drop the
// secondary email (logged via journal): the phone is what's being
// verified at this step, and a stale-or-already-claimed email
// shouldn't fail the whole signup.
//
// Returns (session, created, err). When ConsentService is registered
// and signupConsent is non-nil with at least one consent, records
// those events against the newly-created user.
func (s *LocalUserService) GetOrCreateUserByPhone(phone, defaultRegion, email string, signupConsent *SignupConsent) (*model.UserSession, bool, error) {
	normalized, err := normalizePhone(phone, defaultRegion)
	if err != nil {
		return nil, false, fmt.Errorf("phone: %w", err)
	}
	if existing, lookupErr := s.GetUserByPhone(normalized); lookupErr == nil {
		s.AddUserHistory(existing.Id, 0, "", UserActivityLogin, "A", "phone")
		return existing, false, nil
	}
	// Normalize the secondary email and check for conflict before insert.
	// user_email is UNIQUE; a duplicate would fail the whole transaction
	// and so deny the user a phone-OTP signup just because someone else
	// already claimed the email. We drop the email instead — the user
	// can update it from settings later when they prove ownership.
	secondaryEmail := normalizeEmail(email)
	if secondaryEmail != "" {
		if existing, _ := s.GetUserByEmail(secondaryEmail); existing != nil {
			secondaryEmail = ""
		}
	}
	fresh, createErr := s.createUserByPhone(normalized, secondaryEmail)
	if createErr != nil {
		return nil, false, createErr
	}
	if s.ConsentService != nil && signupConsent != nil && len(signupConsent.Consents) > 0 {
		if consentErr := s.recordSignupConsent(fresh.Id, secondaryEmail, signupConsent); consentErr != nil {
			return fresh, true, fmt.Errorf("user created but consent recording failed: %w", consentErr)
		}
	}
	return fresh, true, nil
}

// NormalizePhone is the port.UserService entry point for phone
// normalization; thin wrapper over the package-private helper.
func (s *LocalUserService) NormalizePhone(input, defaultRegion string) (string, error) {
	return normalizePhone(input, defaultRegion)
}

// normalizeEmail trims whitespace and lowercases the email so equivalent
// addresses (e.g. "Foo@Gmail.com" vs "foo@gmail.com") collapse to a single
// canonical form. Applied at every service-boundary that reads or writes
// user_email so password-signup and social-signup paths can never disagree
// on case and silently create duplicate accounts. Empty input passes through
// unchanged so callers can still pass "" to mean "no email".
func normalizeEmail(email string) string {
	trimmed := strings.TrimSpace(email)
	if trimmed == "" {
		return ""
	}
	return strings.ToLower(trimmed)
}

// normalizePhone converts a raw user-entered phone into E.164 using the
// given region as a default for local-format numbers (e.g. "(416) 555-1234"
// with region "CA" → "+14165551234"). Returns error on unparseable or
// invalid numbers. Empty region defaults to "US".
func normalizePhone(input, defaultRegion string) (string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", fmt.Errorf("phone is required")
	}
	region := strings.ToUpper(strings.TrimSpace(defaultRegion))
	if region == "" {
		region = "US"
	}
	num, err := phonenumbers.Parse(trimmed, region)
	if err != nil {
		return "", fmt.Errorf("parse: %w", err)
	}
	if !phonenumbers.IsValidNumber(num) {
		return "", fmt.Errorf("invalid phone number")
	}
	return phonenumbers.Format(num, phonenumbers.E164), nil
}

// GetOrCreateUserFromSocial signs the identity in and creates an account when
// none is linked and no account owns its email. A non-nil session with an
// error means the account was created but consent recording failed.
func (s *LocalUserService) GetOrCreateUserFromSocial(id ExternalIdentity, signupConsent *SignupConsent) (session *model.UserSession, created bool, err error) {
	session, err = s.GetUserFromExternal(id)
	if !errors.Is(err, ErrNoAccount) {
		return session, false, err
	}
	fresh, err := s.createUserFromSocial(id)
	if err != nil {
		if errors.Is(err, ErrDuplicateEmail) {
			return nil, false, ErrIdentityNotLinked
		}
		if errors.Is(err, ErrIdentityLinked) {
			linked, lookupErr := s.getUserByExternalIdentity(id.Issuer, id.Subject, id.Provider)
			if lookupErr != nil {
				return nil, false, lookupErr
			}
			if linked != nil {
				return linked, false, nil
			}
		}
		return nil, false, err
	}
	if s.ConsentService != nil && signupConsent != nil && len(signupConsent.Consents) > 0 {
		if consentErr := s.recordSignupConsent(fresh.Id, fresh.Email, signupConsent); consentErr != nil {
			return fresh, true, fmt.Errorf("user created but consent recording failed: %w", consentErr)
		}
	}
	return fresh, true, nil
}

// GetUserFromExternal signs in the account linked by issuer and subject, or
// the account whose verified email Google or Apple also verified, which is
// then linked. Any other issuer, or an account that never proved its email,
// gets ErrIdentityNotLinked.
func (s *LocalUserService) GetUserFromExternal(id ExternalIdentity) (*model.UserSession, error) {
	if err := id.validate(); err != nil {
		return nil, err
	}
	linked, err := s.getUserByExternalIdentity(id.Issuer, id.Subject, id.Provider)
	if err != nil {
		return nil, err
	}
	if linked != nil {
		if err := s.storeIdentityGrant(id); err != nil {
			return nil, err
		}
		_ = s.AddUserHistory(linked.Id, 0, "", UserActivityLogin, "A", "social:"+id.Provider)
		return linked, nil
	}
	email := normalizeEmail(id.Email)
	if email == "" {
		return nil, ErrNoAccount
	}
	res, err := s.queryService.Query(s.ctx(), qUserIDByEmail, email)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, ErrNoAccount
	}
	if !id.linksByEmail() || res.Rows[0][1] == nil {
		return nil, ErrIdentityNotLinked
	}
	existing, err := s.GetUserByEmail(email)
	if err != nil {
		return nil, err
	}
	if err := s.LinkExternalIdentity(existing.Id, id); err != nil {
		return nil, err
	}
	existing.Provider = id.Provider
	return existing, nil
}

// MarkEmailVerified records that the user proved control of user_email by
// method, an email_verification_method code.
func (s *LocalUserService) MarkEmailVerified(userID int, method string) error {
	if userID <= 0 || len(method) != 1 {
		return fmt.Errorf("user: user and one-character verification method are required")
	}
	_, err := s.queryService.Query(s.ctx(), qMarkEmailVerified, method, userID)
	return err
}

// LinkExternalIdentity links the identity to an authenticated account. The
// caller must have re-authenticated the user. Linking an identity the account
// already holds is a no-op.
func (s *LocalUserService) LinkExternalIdentity(userID int, id ExternalIdentity) error {
	if err := id.validate(); err != nil {
		return err
	}
	if userID <= 0 {
		return ErrNoAccount
	}
	res, err := s.queryService.Query(s.ctx(), qUserByExternalIdentity, id.Issuer, id.Subject)
	if err != nil {
		return err
	}
	if len(res.Rows) > 0 {
		if int(common.AsInt64(res.Rows[0][0])) == userID {
			return s.storeIdentityGrant(id)
		}
		return ErrIdentityLinked
	}
	if _, err := s.queryService.Query(s.ctx(), qLinkExternalIdentity, userID, id.Provider, id.Issuer, id.Subject, common.NullIfEmpty(id.Grant)); err != nil {
		if pgsql.IsUniqueViolation(err) {
			return ErrIdentityLinked
		}
		return err
	}
	return s.AddUserHistory(userID, 0, "", UserActivityLogin, "A", "link:"+id.Provider)
}

// storeIdentityGrant replaces the grant kept with an existing link; an
// identity without one leaves the stored grant.
func (s *LocalUserService) storeIdentityGrant(id ExternalIdentity) error {
	if id.Grant == "" {
		return nil
	}
	_, err := s.queryService.Query(s.ctx(), qStoreIdentityGrant, id.Grant, id.Issuer, id.Subject)
	return err
}

// recordSignupConsent is the private bridge between signup flows and
// the optional ConsentService. It translates a SignupConsent into the
// ConsentRequest meta shape RecordSignupConsents expects.
func (s *LocalUserService) recordSignupConsent(userID int, email string, sc *SignupConsent) error {
	meta := ConsentRequest{
		PolicyType:      sc.PolicyType,
		PolicyVersion:   sc.PolicyVersion,
		PolicyRegion:    sc.PolicyRegion,
		PolicyLanguage:  sc.PolicyLanguage,
		Region:          sc.Region,
		ClientIP:        sc.ClientIP,
		ClientUserAgent: sc.ClientUserAgent,
		EventRef:        sc.EventRef,
		Phone:           sc.Phone, // links SMS/10DLC consent to the number
	}
	return s.ConsentService.RecordSignupConsents(s.ctx(), userID, email, sc.Consents, meta)
}

// --- Account Deletion (M-3) ---

// DeleteAccount anonymizes the user_account row in place (preserving FK
// integrity for history rows that legal retention requires), revokes every
// access and refresh token, deletes trusted devices, inbox notifications and
// social-provider links, revokes the provider grants those links kept, runs
// the OnDeleted steps in the same transaction and the AfterDeleted steps after
// it, and records a UserActivityDelete history entry. Refuses with
// ErrReasonTooLong before deleting anything, and with ErrLegalHold while the
// user has an unreleased legal hold. The deletion stands once committed; a failed history write is
// journaled.
func (s *LocalUserService) DeleteAccount(userID int, reason string) error {
	if utf8.RuneCountInString(reason) > MaxHistoryReason {
		return ErrReasonTooLong
	}
	grants, err := s.deleteAccount(userID)
	if err != nil {
		return err
	}
	s.revokeGrants(userID, grants)
	if err := s.AddUserHistory(userID, 0, "", UserActivityDelete, UserStatusDeleted, reason); err != nil && s.Journal != nil {
		s.Journal.Error(fmt.Sprintf("delete: user %d: write history: %v", userID, err))
	}
	for _, step := range s.AfterDeleted {
		if err := step(s.ctx(), int64(userID)); err != nil && s.Journal != nil {
			s.Journal.Error(fmt.Sprintf("delete: user %d: AfterDeleted: %v", userID, err))
		}
	}
	return nil
}

// CheckDeletable reports why DeleteAccount would refuse the account now:
// ErrLegalHold, or the error of Deletable.
func (s *LocalUserService) CheckDeletable(userID int) error {
	hold, err := s.queryService.Query(s.ctx(), qActiveLegalHold, userID)
	if err != nil {
		return fmt.Errorf("delete: check legal hold: %w", err)
	}
	if len(hold.Rows) > 0 {
		return ErrLegalHold
	}
	if s.Deletable == nil {
		return nil
	}
	return s.Deletable(s.ctx(), int64(userID))
}

type identityGrant struct{ issuer, sealed string }

// deleteAccount anonymizes the account and returns the grants its dropped
// links kept.
func (s *LocalUserService) deleteAccount(userID int) ([]identityGrant, error) {
	if userID <= 0 {
		return nil, fmt.Errorf("delete: user id is required")
	}
	lock := s.tokenCutoffLock(userID)
	lock.Lock()
	defer lock.Unlock()
	ctx := s.ctx()
	tx, err := s.database.BeginTx(ctx, LocalUserQueries)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = data.RollbackDetached(tx)
		}
	}()
	locked, err := tx.Query(ctx, qLockUserAccount, userID)
	if err != nil {
		return nil, fmt.Errorf("delete: lock user_account: %w", err)
	}
	if len(locked.Rows) == 0 {
		return nil, fmt.Errorf("delete: user %d not found", userID)
	}
	hold, err := tx.Query(ctx, qActiveLegalHold, userID)
	if err != nil {
		return nil, fmt.Errorf("delete: check legal hold: %w", err)
	}
	if len(hold.Rows) > 0 {
		return nil, ErrLegalHold
	}
	res, err := tx.Query(ctx, qIdentityGrantsForUser, userID)
	if err != nil {
		return nil, fmt.Errorf("delete: read identity grants: %w", err)
	}
	grants := make([]identityGrant, 0, len(res.Rows))
	for _, row := range res.Rows {
		grants = append(grants, identityGrant{issuer: common.AsString(row[0]), sealed: common.AsString(row[1])})
	}
	steps := []struct {
		query, what string
		args        []any
	}{
		{qAnonymizeUserAccount, "anonymize user_account", []any{fmt.Sprintf("deleted+%d@local.invalid", userID), fmt.Sprintf("deleted-%d", userID), userID}},
		{qDeleteExternalIdentities, "remove external identities", []any{userID}},
		{qDeleteTrustedDevices, "remove trusted devices", []any{userID}},
		{qDeactivateDeviceTokensForUser, "deactivate device tokens", []any{userID}},
		{qRevokeAllRefreshTokensForID, "revoke refresh tokens", []any{userID}},
		{qDeleteUserNotifications, "remove inbox notifications", []any{userID}},
	}
	for _, step := range steps {
		if _, err := tx.Query(ctx, step.query, step.args...); err != nil {
			return nil, fmt.Errorf("delete: %s: %w", step.what, err)
		}
	}
	for _, step := range s.OnDeleted {
		if err := step(ctx, tx, int64(userID)); err != nil {
			return nil, fmt.Errorf("delete: OnDeleted: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("delete: commit: %w", err)
	}
	committed = true
	s.forgetTokenCutoff(userID)
	return grants, nil
}

// revokeGrants revokes a deleted account's provider grants. The deletion
// stands either way; a failed revocation is journaled.
func (s *LocalUserService) revokeGrants(userID int, grants []identityGrant) {
	for _, g := range grants {
		err := errors.New("no GrantRevoker configured")
		if s.GrantRevoker != nil {
			err = s.GrantRevoker.RevokeGrant(s.ctx(), g.issuer, g.sealed)
		}
		if err != nil && s.Journal != nil {
			s.Journal.Error(fmt.Sprintf("delete: user %d: revoke grant from %s: %v", userID, g.issuer, err))
		}
	}
}

// --- Helpers ---

// generateRandomToken returns a hex-encoded random byte string of the
// given length. Returns an error when the OS entropy source rejects
// the read — rare but possible on a misconfigured kernel — so callers
// never silently fall back to all-zero bytes.
func generateRandomToken(length int) (string, error) {
	b := make([]byte, length)
	if _, err := crand.Read(b); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// generateRandomCode returns a length-character code drawn from a
// 32-symbol alphabet (no I/O/0/1 to avoid lookalike-character
// confusion). Same crand-error contract as generateRandomToken.
func generateRandomCode(length int) (string, error) {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, length)
	if _, err := crand.Read(b); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b), nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// hashBackupCode produces a "<saltHex>:<hashHex>" string for a single
// 2FA backup code. The salt is 16 random bytes per code so rainbow-
// table precomputation across users is impossible; SHA-256 of the
// salt-prefixed code makes the verify path microsecond-cheap rather
// than the ~250ms / cost-12 bcrypt verify it replaced (v0.4.3 perf).
//
// Security argument vs bcrypt:
//   - Backup codes are 8 chars from a 32-symbol alphabet (~40 bits).
//     Even bcrypt-12 only buys ~2^17× resistance — so a DB-compromise
//     attacker with a single GPU recovers all codes in hours either
//     way. The realistic threat model for backup codes is online
//     guessing, which is gated by the 5-attempt-then-lock policy on
//     login_attempts. SHA-256+salt loses ~minutes of offline
//     hardness per code in exchange for ~250× faster Setup2FA and
//     a 10× faster worst-case VerifyBackupCode.
//   - Per-code random salt closes the rainbow-table vector that a
//     plain SHA-256 would leave open.
//
// Format: each code stored as `<32-hex-char-salt>:<64-hex-char-hash>`.
// The 16+32-byte raw form is hex-encoded so the bytes survive
// transit through any byte-unsafe column type the consumer might use.
func hashBackupCode(code string) (string, error) {
	salt := make([]byte, 16)
	if _, err := crand.Read(salt); err != nil {
		return "", fmt.Errorf("hash backup code: %w", err)
	}
	h := sha256.Sum256(append(append([]byte{}, salt...), []byte(code)...))
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(h[:]), nil
}

// verifyBackupCodeHash compares a candidate code against a stored
// "<saltHex>:<hashHex>" entry in constant time. Returns false on any
// shape mismatch (malformed entry, wrong-length pieces) without
// revealing where the parse failed.
func verifyBackupCodeHash(stored, candidate string) bool {
	colon := strings.IndexByte(stored, ':')
	if colon <= 0 || colon == len(stored)-1 {
		return false
	}
	salt, err := hex.DecodeString(stored[:colon])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(stored[colon+1:])
	if err != nil || len(want) != sha256.Size {
		return false
	}
	got := sha256.Sum256(append(append([]byte{}, salt...), []byte(candidate)...))
	return subtle.ConstantTimeCompare(want, got[:]) == 1
}

var _ UserService = (*LocalUserService)(nil)

var _ IdentityAccountCreator = (*LocalUserService)(nil)

var _ port.RecipientResolver = (*LocalUserService)(nil)
