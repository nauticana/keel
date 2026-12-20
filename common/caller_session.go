package common

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nauticana/keel/model"
)

var ErrUnauthenticated = errors.New("no authenticated principal, subject, user, or api key in context")

var ErrCallerIdentityConflict = errors.New("authenticated principal and subject disagree")

// CallerSession is what keel's middleware established for a request, readable anywhere a context flows —
// handlers, services, and workers alike.
type CallerSession struct {
	Principal *model.TokenPrincipal
	Subject   string
	PartnerID int64
	UserID    int64
	APIKeyID  int64
	// SecondFactor: the user's sign-in session passed a second factor.
	SecondFactor bool
	Scopes       []string
	RequestID    string
	// Location is the client's zone for server-rendered output; UTC when the request sent none.
	Location *time.Location
}

// CallerSessionFromContext fails closed: an unauthenticated context is an error, never an empty session.
func CallerSessionFromContext(ctx context.Context) (CallerSession, error) {
	if ctx == nil {
		return CallerSession{}, ErrUnauthenticated
	}
	s := CallerSession{RequestID: RequestIDFromContext(ctx), Location: LocationFromContext(ctx)}
	s.Principal, _ = ctx.Value(AuthPrincipal).(*model.TokenPrincipal)
	s.Subject, _ = ctx.Value(Subject).(string)
	s.PartnerID, _ = ctx.Value(PartnerID).(int64)
	s.UserID, _ = ctx.Value(UserID).(int64)
	s.APIKeyID, _ = ctx.Value(ApiKeyID).(int64)
	s.SecondFactor = SecondFactorPassed(ctx)
	if raw, ok := ctx.Value(Scopes).(string); ok {
		s.Scopes = strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ',' })
	}
	if s.Principal != nil {
		if s.Subject != "" && s.Principal.Subject != "" && s.Subject != s.Principal.Subject {
			return CallerSession{}, ErrCallerIdentityConflict
		}
		if s.Subject == "" {
			s.Subject = s.Principal.Subject
		}
		// The validated token principal is authoritative. A separate context value must never broaden its scopes.
		s.Scopes = append([]string(nil), s.Principal.Scopes...)
	}
	if strings.TrimSpace(s.Subject) == "" && s.APIKeyID <= 0 && s.UserID <= 0 {
		return CallerSession{}, ErrUnauthenticated
	}
	return s, nil
}

// WithCallerSession binds a session where no middleware runs, such as a worker acting on a claimed job.
func WithCallerSession(ctx context.Context, s CallerSession) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.Principal != nil {
		ctx = context.WithValue(ctx, AuthPrincipal, s.Principal)
		s.Scopes = s.Principal.Scopes
	}
	if s.Subject != "" {
		ctx = context.WithValue(ctx, Subject, s.Subject)
	}
	if s.PartnerID > 0 {
		ctx = context.WithValue(ctx, PartnerID, s.PartnerID)
	}
	if s.UserID > 0 {
		ctx = context.WithValue(ctx, UserID, s.UserID)
	}
	if s.APIKeyID > 0 {
		ctx = context.WithValue(ctx, ApiKeyID, s.APIKeyID)
	}
	if s.SecondFactor {
		ctx = context.WithValue(ctx, SecondFactor, true)
	}
	if len(s.Scopes) > 0 {
		ctx = context.WithValue(ctx, Scopes, strings.Join(s.Scopes, " "))
	}
	ctx = WithLocation(ctx, s.Location)
	return WithRequestID(ctx, s.RequestID)
}

// SecondFactorPassed reports whether the context's session passed a second factor.
func SecondFactorPassed(ctx context.Context) bool {
	passed, _ := ctx.Value(SecondFactor).(bool)
	return passed
}

func (s CallerSession) HasScope(scope string) bool {
	return slices.Contains(s.Scopes, scope)
}
