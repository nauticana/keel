package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/config"
	"github.com/nauticana/keel/logger"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/user"
)

// sessionCtxKey is the context key under which ParseSession caches the
// validated session for the lifetime of one request, avoiding repeated
// HMAC-verify cost when an authenticated handler calls GetUser /
// GetPartner / RequireSession back-to-back.
type sessionCtxKey struct{}

// sessionMissCtxKey marks "we already tried to parse and there was no
// valid session" so subsequent ParseSession calls don't re-attempt HMAC
// verification of a missing/invalid token.
type sessionMissCtxKey struct{}

// nilUserServiceLogged reports the missing UserService once per process.
var nilUserServiceLogged atomic.Bool

type AbstractHandler struct {
	// UserService verifies sessions. It is optional for routes that read no
	// session (signature-verified webhooks, guest checkout); without it every
	// session read is a miss, so RequireSession answers 401.
	UserService user.UserService
	// Journal, when wired by the including handler, receives the real cause
	// of every 5xx and every WriteServiceError 4xx, correlated by request_id,
	// since neither reaches the client. Left nil → no server-side log.
	Journal logger.ApplicationLogger
}

// ParseSession returns the JWT-bearing session on the request, or nil when
// the Authorization header is missing, malformed, or fails JWT validation.
// Stateless — no DB call.
//
// The first call per request memoizes the result in the request context
// (under sessionCtxKey / sessionMissCtxKey) so subsequent helpers
// (GetUser, GetPartner, RequireSession, ReadAuthRequest) on the same
// request reuse the validated session instead of re-running HMAC verify.
// Tightens the per-request CPU footprint on authenticated handlers that
// historically parsed the JWT 2–3× on the same path.
//
// The cache is per-request (not process-wide) so a session refresh on
// the next request still parses freshly. Callers that want the canonical
// 401-on-miss behaviour should use RequireSession instead.
// SessionTokens starts a session from r's device and mints the access JWT and
// refresh token for a completed login; callers add their extra response
// fields to the returned map and pass an error to WriteServiceError.
func (h *AbstractHandler) SessionTokens(w http.ResponseWriter, r *http.Request, session *model.UserSession) (map[string]any, error) {
	device, err := sessionDevice(w, r, true)
	if err != nil {
		return nil, err
	}
	refresh, err := h.UserService.CreateRefreshToken(session, device)
	if err != nil {
		return nil, err
	}
	token, err := h.UserService.CreateJWT(session)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"token":        token,
		"refreshToken": refresh,
		"userId":       session.Id,
		"partnerId":    session.PartnerId,
	}, nil
}

func (h *AbstractHandler) ParseSession(r *http.Request) *model.UserSession {
	ctx := r.Context()
	if v, ok := ctx.Value(sessionCtxKey{}).(*model.UserSession); ok {
		return v
	}
	if _, miss := ctx.Value(sessionMissCtxKey{}).(struct{}); miss {
		return nil
	}
	// Scheme match is case-insensitive per RFC 7235 — and must agree with
	// HttpBackend.SSOMiddleware, which also uses EqualFold, so a handler's
	// RequireSession behaves identically inside and outside that middleware.
	auth := r.Header.Get("Authorization")
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		stashSessionMiss(r)
		return nil
	}
	session := h.parseToken(strings.TrimSpace(auth[7:]))
	if session == nil {
		stashSessionMiss(r)
		return nil
	}
	stashSession(r, session)
	return session
}

// parseToken verifies a bearer token; nil when it is invalid or no
// UserService is wired, which is logged once as a misconfiguration.
func (h *AbstractHandler) parseToken(token string) *model.UserSession {
	if h.UserService == nil {
		if h.Journal != nil && nilUserServiceLogged.CompareAndSwap(false, true) {
			h.Journal.Error("handler reads a session without a UserService; answering 401")
		}
		return nil
	}
	session, err := h.UserService.ParseJWT(token)
	if err != nil {
		return nil
	}
	return session
}

// stashSession caches a successfully-parsed session on the request so
// subsequent ParseSession calls in the same request return without
// re-verifying the JWT. Mutates the *http.Request in place by swapping
// in a derived context — safe because every helper reads the context
// from the request and Request itself is not shared across goroutines.
func stashSession(r *http.Request, session *model.UserSession) {
	ctx := context.WithValue(r.Context(), sessionCtxKey{}, session)
	if session.TwoFactorVerifiedAt > 0 {
		ctx = context.WithValue(ctx, common.SecondFactor, true)
	}
	*r = *r.WithContext(ctx)
}

func stashSessionMiss(r *http.Request) {
	ctx := context.WithValue(r.Context(), sessionMissCtxKey{}, struct{}{})
	*r = *r.WithContext(ctx)
}

// GetUser returns the authenticated user id, or -1 when there is no session.
func (h *AbstractHandler) GetUser(r *http.Request) int {
	if session := h.ParseSession(r); session != nil {
		return session.Id
	}
	return -1
}

// GetPartner returns the authenticated partner id, or -1 when there is no
// session or the session has no partner association.
func (h *AbstractHandler) GetPartner(r *http.Request) int64 {
	if session := h.ParseSession(r); session != nil {
		return session.PartnerId
	}
	return -1
}

// RequireSession returns the session in the JWT, or writes a 401 RFC 7807
// envelope and returns ok=false when no session is present. Callers should
// early-return on ok=false:
//
//	session, ok := h.RequireSession(w, r)
//	if !ok { return }
func (h *AbstractHandler) RequireSession(w http.ResponseWriter, r *http.Request) (*model.UserSession, bool) {
	session := h.ParseSession(r)
	if session == nil {
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", "Invalid or missing session")
		return nil, false
	}
	return session, true
}

// RequireUser returns the authenticated user id, or writes a 401 and
// returns ok=false when none is present.
func (h *AbstractHandler) RequireUser(w http.ResponseWriter, r *http.Request) (int, bool) {
	session, ok := h.RequireSession(w, r)
	if !ok {
		return 0, false
	}
	return session.Id, true
}

// RequirePartner returns the authenticated partner id, or writes a 401 and
// returns ok=false when no partner is associated with the session.
func (h *AbstractHandler) RequirePartner(w http.ResponseWriter, r *http.Request) (int64, bool) {
	session, ok := h.RequireSession(w, r)
	if !ok {
		return 0, false
	}
	partnerID, err := h.SessionPartner(session)
	if err != nil {
		h.WriteError(w, http.StatusUnauthorized, "Unauthorized", err.Error())
		return 0, false
	}
	return partnerID, true
}

// SessionPartner is RequirePartner for functions that receive a session
// instead of a ResponseWriter (JSONFunc); the error is a 401 *APIError.
func (h *AbstractHandler) SessionPartner(session *model.UserSession) (int64, error) {
	if session == nil || session.PartnerId <= 0 {
		return 0, NewAPIError(http.StatusUnauthorized, "No partner associated with session")
	}
	return session.PartnerId, nil
}

// ReadRequest reads the request body (capped at config.Config().MaxRequestSize) and
// decodes it into req with common.DecodeJSON. Writes 400 on read or decode
// failure and returns ok=false. Returns true with req populated on success. Use
// for public endpoints that do not require an authenticated session.
func (h *AbstractHandler) ReadRequest(w http.ResponseWriter, r *http.Request, req any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, config.Config().MaxRequestSize)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "Failed to read request body")
		return false
	}
	if err := common.DecodeJSON(body, req); err != nil {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "Invalid JSON: "+err.Error())
		return false
	}
	return true
}

// ReadAuthRequest combines RequireSession and ReadRequest. Returns the
// session and ok=true on success; on any failure (no JWT, oversize body,
// bad JSON) writes the appropriate response and returns (nil, false).
func (h *AbstractHandler) ReadAuthRequest(w http.ResponseWriter, r *http.Request, req any) (*model.UserSession, bool) {
	session, ok := h.RequireSession(w, r)
	if !ok {
		return nil, false
	}
	if !h.ReadRequest(w, r, req) {
		return nil, false
	}
	return session, true
}

// ReadStrictRequest is the strict-schema sibling of ReadRequest:
// requests carrying JSON fields not declared on req return 400.
// Use this on security-sensitive endpoints (Disable2FA, DeleteAccount,
// payment-method delete) where an injected unknown field could
// camouflage an attempt to override an internal flag the JSON gateway
// in front of keel didn't catch.
//
// Hot REST paths should keep using ReadRequest — strict-schema parsing
// is a nice-to-have, not a hot-path concern, and breaking client
// compatibility on a typo would surface as a customer-visible bug.
func (h *AbstractHandler) ReadStrictRequest(w http.ResponseWriter, r *http.Request, req any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, config.Config().MaxRequestSize)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "Failed to read request body")
		return false
	}
	if err := common.DecodeStrictJSON(body, req); err != nil {
		h.WriteError(w, http.StatusBadRequest, "Bad Request", "Invalid JSON: "+err.Error())
		return false
	}
	return true
}

// PartnerFromCtx returns the partner id injected by APIKeyMiddleware after
// validating the X-API-Key header. Use this in /pubapi/* handlers. Returns
// -1 if the request never went through the middleware. Note: this reads
// from the request context, NOT the JWT — pubapi traffic has no JWT.
func (h *AbstractHandler) PartnerFromCtx(r *http.Request) int64 {
	if v, ok := r.Context().Value(common.PartnerID).(int64); ok {
		return v
	}
	return -1
}

// HasScope reports whether the request's granted scopes include scope, from
// the OAuth principal if present, else the comma-separated X-API-Key string.
func (h *AbstractHandler) HasScope(r *http.Request, scope string) bool {
	if scope == "" {
		return false
	}
	if p, ok := r.Context().Value(common.AuthPrincipal).(*model.TokenPrincipal); ok && p != nil {
		return slices.Contains(p.Scopes, scope)
	}
	raw, _ := r.Context().Value(common.Scopes).(string)
	for s := range strings.SplitSeq(raw, ",") {
		if strings.TrimSpace(s) == scope {
			return true
		}
	}
	return false
}

// RequireScope returns true when the API key's scopes include scope, or
// writes a 403 and returns false otherwise.
func (h *AbstractHandler) RequireScope(w http.ResponseWriter, r *http.Request, scope string) bool {
	if !h.HasScope(r, scope) {
		h.WriteError(w, http.StatusForbidden, "Forbidden", fmt.Sprintf("scope %q required", scope))
		return false
	}
	return true
}

// RequireFields validates that every value in fields is non-empty after
// TrimSpace. On any miss it writes a 400 listing the missing field names
// (alphabetically) and returns false; on full satisfaction returns true.
// Map keys are the user-facing field names that appear in the 400 detail.
//
//	if !h.RequireFields(w, map[string]string{
//	    "email":    req.Email,
//	    "password": req.Password,
//	}) { return }
func (h *AbstractHandler) RequireFields(w http.ResponseWriter, fields map[string]string) bool {
	var missing []string
	for name, value := range fields {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return true
	}
	sort.Strings(missing)
	h.WriteError(w, http.StatusBadRequest, "Bad Request",
		"missing required field(s): "+strings.Join(missing, ", "))
	return false
}

// RequireMethod returns true when r.Method is one of the allowed methods,
// or writes a 405 with an Allow header and returns false. One-line guard
// at the top of HTTP-method-restricted handlers:
//
//	if !h.RequireMethod(w, r, http.MethodPost) { return }
//
// For multi-method endpoints, pass each:
//
//	if !h.RequireMethod(w, r, http.MethodPost, http.MethodDelete) { return }
func (h *AbstractHandler) RequireMethod(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	if slices.Contains(methods, r.Method) {
		return true
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	h.WriteError(w, http.StatusMethodNotAllowed, "Method Not Allowed",
		"Use "+strings.Join(methods, ", "))
	return false
}

// RequireQueryInt64 reads r.URL.Query().Get(name), parses it as int64, and
// returns (value, true) on success. On missing or unparseable value, writes
// a 400 RFC 7807 envelope with a descriptive detail and returns (0, false).
//
//	id, ok := h.RequireQueryInt64(w, r, "id")
//	if !ok { return }
func (h *AbstractHandler) RequireQueryInt64(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		h.WriteError(w, http.StatusBadRequest, "Bad Request",
			fmt.Sprintf("missing required query parameter %q", name))
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		h.WriteError(w, http.StatusBadRequest, "Bad Request",
			fmt.Sprintf("invalid %s: %s", name, err.Error()))
		return 0, false
	}
	return v, true
}

// EnsureRequestID returns a request whose context contains a correlation id.
// Existing middleware-bound ids win; otherwise a new id is generated once and
// reused by the handler, service, metrics exemplar, and error response.
func EnsureRequestID(r *http.Request) *http.Request {
	if r == nil || common.RequestIDFromContext(r.Context()) != "" {
		return r
	}
	return r.WithContext(common.WithRequestID(r.Context(), common.NewRequestID()))
}

// WriteError writes an RFC 7807 problem-detail response. Status 5xx
// responses get a stable opaque request id so operators can correlate
// the user-visible error to a structured log line, and the caller's
// detail string is replaced with a generic message — internal errors
// are not safe to leak to unauthenticated clients verbatim. 4xx
// passes the caller's detail through unchanged because validation
// messages are intentionally surfaced to the user.
//
// The request id surfaced in the response prefers the value injected
// by upstream request-id middleware (via context.WithValue(ctx,
// common.RequestID, "<token>"); see WriteRequestError for the
// request-aware variant). When no middleware is wired, a fresh
// opaque token is generated per call so 5xx responses still carry a
// usable correlation id.
func (h *AbstractHandler) WriteError(w http.ResponseWriter, status int, title, detail string) {
	h.writeError(nil, w, status, title, detail)
}

// WriteRequestError is the request-aware sibling of WriteError. When
// request-id middleware injects a value via context.WithValue(r.Context(),
// common.RequestID, ...), the surfaced request_id matches whatever
// that middleware bound — so a single id ties the response, the
// access log, and the application log together (P2-09).
//
// Existing handlers that already call WriteError continue to work
// unchanged; consumers wanting cross-log correlation should switch
// to WriteRequestError where the request is in scope.
func (h *AbstractHandler) WriteRequestError(r *http.Request, w http.ResponseWriter, status int, title, detail string) {
	h.writeError(r, w, status, title, detail)
}

func (h *AbstractHandler) writeError(r *http.Request, w http.ResponseWriter, status int, title, detail string) {
	h.writeProblem(r, w, status, title, detail, "", "", nil)
}

// writeProblem logs cause (for 5xx, detail when cause is empty) with the
// request_id; a 4xx is logged only when a cause is given.
func (h *AbstractHandler) writeProblem(r *http.Request, w http.ResponseWriter, status int, title, detail, code, cause string, details any) {
	requestID := ""
	if r != nil {
		requestID = common.RequestIDFromContext(r.Context())
	}
	if requestID == "" {
		requestID = common.NewRequestID()
	}
	if status >= http.StatusInternalServerError {
		if cause == "" {
			cause = detail
		}
		h.logProblem(r, requestID, status, title, cause)
		detail = common.InternalErrorDetail
		details = nil
	} else if cause != "" {
		h.logProblem(r, requestID, status, title, cause)
	}
	if status == http.StatusForbidden {
		if lift := h.secondFactorCode(r); lift != "" {
			code = lift
		}
	}
	_ = common.WriteProblem(w, common.ProblemDetail{
		Type:      "about:blank",
		Title:     title,
		Status:    status,
		Detail:    detail,
		Code:      code,
		RequestID: requestID,
		Details:   details,
	})
}

// ScrubAuthHeader returns a derived *http.Request with secret-bearing
// headers (Authorization, X-API-Key, Cookie) replaced by "<scrubbed>".
// Headers on the returned request are cloned so subsequent handler
// code reading r.Header.Get("Authorization") sees the original value;
// only the log-formatter sees the scrubbed copy. Callers wire this
// into their log-formatter hooks:
//
//	logger.LogRequest(handler.ScrubAuthHeader(r))
//
// Pre-v0.5 this mutated r.Header in place — surprising and incorrect
// when the same request continued to handler code expecting the
// real Authorization value.
func ScrubAuthHeader(r *http.Request) *http.Request {
	if r == nil {
		return r
	}
	cloned := r.Clone(r.Context())
	if cloned.Header == nil {
		return cloned
	}
	if cloned.Header.Get("Authorization") != "" {
		cloned.Header.Set("Authorization", "<scrubbed>")
	}
	if cloned.Header.Get("X-API-Key") != "" {
		cloned.Header.Set("X-API-Key", "<scrubbed>")
	}
	if cloned.Header.Get("Cookie") != "" {
		cloned.Header.Set("Cookie", "<scrubbed>")
	}
	return cloned
}

func (h *AbstractHandler) logProblem(r *http.Request, requestID string, status int, title, cause string) {
	if h.Journal == nil {
		return
	}
	log := h.Journal.Warning
	if status >= http.StatusInternalServerError {
		log = h.Journal.Error
	}
	userID := -1
	where := ""
	if r != nil {
		where = " " + r.Method + " " + r.URL.Path
		if session, ok := r.Context().Value(sessionCtxKey{}).(*model.UserSession); ok && session != nil {
			userID = session.Id
		}
	}
	log(fmt.Sprintf("request_id=%s status=%d user=%d%s %s: %s", requestID, status, userID, where, title, cause))
}

// admitExternalSignIn classifies a verified external sign-in, checks it
// against the SSO policy and records the method on the session. It writes the
// response and returns false when the sign-in is refused.
func (h *AbstractHandler) admitExternalSignIn(w http.ResponseWriter, r *http.Request, session *model.UserSession, identity user.ExternalIdentity) bool {
	method, err := h.UserService.ExternalSignInMethod(session.PartnerId, identity)
	if err == nil {
		err = h.UserService.CheckSignInMethod(session.Id, method)
	}
	if err != nil {
		h.WriteServiceError(w, r, err)
		return false
	}
	session.SignInMethod = method
	return true
}
