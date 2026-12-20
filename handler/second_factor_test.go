package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nauticana/keel/config"
	"github.com/nauticana/keel/limiter"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/user"
)

// factorUsers is the slice of user.UserService the second-factor paths touch.
type factorUsers struct {
	user.UserService
	enabled   bool
	refusal   error // CheckDeletable
	calls     []string
	keptAlive int64
}

func (u *factorUsers) GetUserById(id int) (*model.UserSession, error) {
	return &model.UserSession{Id: id, TwoFactorEnabled: u.enabled}, nil
}
func (u *factorUsers) IsTrustedDevice(int, string) (bool, error) { return false, nil }
func (u *factorUsers) CreateLoginToken(int, string) (string, error) {
	return "login-token", nil
}
func (u *factorUsers) VerifyPasswordByID(_ int, password string) (bool, error) {
	u.calls = append(u.calls, "password")
	return password == "right", nil
}
func (u *factorUsers) Verify2FA(_ int, code string) (bool, error) {
	u.calls = append(u.calls, "totp")
	if code == "replay" {
		return false, user.ErrTwoFactorCodeUsed
	}
	return code == "123456", nil
}
func (u *factorUsers) Setup2FA(int) (string, string, error) {
	u.calls = append(u.calls, "setup")
	return "SECRET", "otpauth://x", nil
}
func (u *factorUsers) Confirm2FA(_ int, keep int64, code string) ([]string, error) {
	u.keptAlive = keep
	if code != "123456" {
		return nil, nil
	}
	return []string{"b1"}, nil
}
func (u *factorUsers) Disable2FA(_ int, keep int64) error {
	u.calls = append(u.calls, "disable")
	u.keptAlive = keep
	return nil
}
func (u *factorUsers) MarkSecondFactor(s *model.UserSession) error {
	s.TwoFactorVerifiedAt = 1_700_000_000
	return nil
}
func (u *factorUsers) CreateJWT(s *model.UserSession) (string, error) {
	return fmt.Sprintf("jwt-%d", s.TwoFactorVerifiedAt), nil
}
func (u *factorUsers) CheckDeletable(int) error { return u.refusal }
func (u *factorUsers) DeleteAccount(int, string) error {
	u.calls = append(u.calls, "delete")
	return nil
}

func factorCall(serve http.HandlerFunc, body string) (*httptest.ResponseRecorder, map[string]any) {
	r := httptest.NewRequest(http.MethodPost, "/api/user/2fa", strings.NewReader(body))
	stashSession(r, &model.UserSession{Id: 3, SessionID: 77})
	w := httptest.NewRecorder()
	serve(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if data, ok := out["data"].(map[string]any); ok {
		out = data
	}
	return w, out
}

func setSecondFactorAllMethods(t *testing.T, on bool) {
	t.Helper()
	prior := config.Config()
	next := *prior
	next.SecondFactorAllMethods = on
	config.SetConfig(&next)
	t.Cleanup(func() { config.SetConfig(prior) })
}

func TestPossessionSignInStopsForSecondFactorOnlyWhenConfigured(t *testing.T) {
	for _, c := range []struct{ flag, enabled, want bool }{
		{false, true, false}, {true, false, false}, {true, true, true},
	} {
		setSecondFactorAllMethods(t, c.flag)
		h := &AbstractHandler{UserService: &factorUsers{enabled: c.enabled}}
		w := httptest.NewRecorder()
		got := h.possessionSecondFactorPending(w, httptest.NewRequest(http.MethodPost, "/public/otp/verify", nil), &model.UserSession{Id: 3})
		if got != c.want || (got && !strings.Contains(w.Body.String(), `"twoFactorRequired":true`)) {
			t.Errorf("%+v: pending = %v, body %s", c, got, w.Body)
		}
	}
}

func TestForbiddenNamesTheMissingSecondFactor(t *testing.T) {
	for _, c := range []struct {
		session model.UserSession
		want    string
	}{
		{model.UserSession{Id: 3, SecondFactorRequired: true}, codeSecondFactorRequired},
		{model.UserSession{Id: 3, SecondFactorRequired: true, TwoFactorVerifiedAt: 5}, ""},
		{model.UserSession{Id: 3}, ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
		stashSession(r, &c.session)
		w := httptest.NewRecorder()
		(&AbstractHandler{}).WriteRequestError(r, w, http.StatusForbidden, "Forbidden", "not allowed")
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if code, _ := out["code"].(string); code != c.want {
			t.Errorf("%+v: code = %q, want %q", c.session, code, c.want)
		}
	}
}

func TestWriteServiceErrorWritesCarriedHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	err := fmt.Errorf("promo: %w", &limiter.LimitError{After: 12_000_000_000})
	(&AbstractHandler{}).WriteServiceError(w, httptest.NewRequest(http.MethodPost, "/x", nil), err)
	if got := w.Header().Get("Retry-After"); got != "12" {
		t.Fatalf("Retry-After = %q, want 12", got)
	}
}

func TestSetup2FAOverAnActiveAuthenticatorNeedsItsCode(t *testing.T) {
	users := &factorUsers{enabled: true}
	h := &SecurityHandler{AbstractHandler: AbstractHandler{UserService: users}}
	if w, _ := factorCall(h.Setup2FA, `{"password":"right"}`); w.Code != http.StatusUnauthorized || len(users.calls) != 0 {
		t.Fatalf("password alone = %d %v", w.Code, users.calls)
	}
	if w, out := factorCall(h.Setup2FA, `{"twoFactorCode":"123456"}`); w.Code != http.StatusOK || out["secret"] != "SECRET" || out["backupCodes"] != nil {
		t.Fatalf("current code = %d %v", w.Code, out)
	}
	users.enabled = false
	if w, _ := factorCall(h.Setup2FA, `{"password":"right"}`); w.Code != http.StatusOK {
		t.Fatalf("first setup = %d", w.Code)
	}
}

func TestConfirm2FAKeepsTheSessionAndMarksIt(t *testing.T) {
	users := &factorUsers{}
	h := &SecurityHandler{AbstractHandler: AbstractHandler{UserService: users}}
	if w, _ := factorCall(h.Confirm2FA, `{"code":"000000"}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code = %d", w.Code)
	}
	w, out := factorCall(h.Confirm2FA, `{"code":"123456"}`)
	if w.Code != http.StatusOK || users.keptAlive != 77 || out["token"] != "jwt-1700000000" || len(out["backupCodes"].([]any)) != 1 {
		t.Fatalf("confirm = %d %v kept %d", w.Code, out, users.keptAlive)
	}
}

func TestVerify2FAInSessionMarksItAndNamesAReplay(t *testing.T) {
	h := &SecurityHandler{AbstractHandler: AbstractHandler{UserService: &factorUsers{}}}
	if w, out := factorCall(h.Verify2FA, `{"code":"123456"}`); w.Code != http.StatusOK || out["token"] != "jwt-1700000000" {
		t.Fatalf("step-up = %d %v", w.Code, out)
	}
	if w, out := factorCall(h.Verify2FA, `{"code":"replay"}`); w.Code != http.StatusUnauthorized || out["code"] != "second_factor_code_used" {
		t.Fatalf("replay = %d %v", w.Code, out)
	}
}

func TestDisable2FANeedsACodeAndAnotherProof(t *testing.T) {
	for body, want := range map[string]int{
		`{"password":"right"}`:                       http.StatusBadRequest,
		`{"code":"123456"}`:                          http.StatusUnauthorized,
		`{"code":"123456","twoFactorCode":"123456"}`: http.StatusUnauthorized,
		`{"code":"000000","password":"right"}`:       http.StatusUnauthorized,
		`{"code":"123456","password":"right"}`:       http.StatusOK,
	} {
		users := &factorUsers{}
		h := &SecurityHandler{AbstractHandler: AbstractHandler{UserService: users}}
		w, _ := factorCall(h.Disable2FA, body)
		disabled := len(users.calls) > 0 && users.calls[len(users.calls)-1] == "disable"
		if w.Code != want || disabled != (want == http.StatusOK) || (disabled && users.keptAlive != 77) {
			t.Errorf("%s = %d, calls %v", body, w.Code, users.calls)
		}
	}
}

func TestDeleteAccountAsksBeforeSpendingTheProof(t *testing.T) {
	refusal := errors.New("open booking")
	RegisterErrorCode(refusal, http.StatusConflict, "open_booking")
	for _, c := range []struct {
		refusal error
		want    int
		code    string
	}{
		{refusal, http.StatusConflict, "open_booking"},
		{user.ErrLegalHold, http.StatusConflict, ""},
		{nil, http.StatusNoContent, ""},
	} {
		users := &factorUsers{refusal: c.refusal}
		h := &SecurityHandler{AbstractHandler: AbstractHandler{UserService: users}}
		r := httptest.NewRequest(http.MethodDelete, "/api/user/account", strings.NewReader(`{"password":"right"}`))
		stashSession(r, &model.UserSession{Id: 3})
		w := httptest.NewRecorder()
		h.DeleteAccount(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		code, _ := out["code"].(string)
		if w.Code != c.want || code != c.code || (c.refusal != nil && len(users.calls) != 0) {
			t.Errorf("%v = %d %q, calls %v", c.refusal, w.Code, code, users.calls)
		}
	}
}

func TestProfileExtendAddsApplicationMembers(t *testing.T) {
	refusal := errors.New("profile store down")
	for _, fail := range []bool{false, true} {
		h := &ProfileHandler{AbstractHandler: AbstractHandler{UserService: &factorUsers{}}}
		h.Extend = func(_ context.Context, session *model.UserSession, profile map[string]any) error {
			if fail {
				return refusal
			}
			profile["photo"] = fmt.Sprintf("avatars/%d", session.Id)
			return nil
		}
		w, out := factorCall(h.GetProfile, "")
		if fail && w.Code != http.StatusInternalServerError {
			t.Errorf("failed extension = %d", w.Code)
		}
		if !fail && (out["photo"] != "avatars/3" || out["twoFactorEnabled"] != false) {
			t.Errorf("profile = %v", out)
		}
	}
}
