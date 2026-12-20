package user

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
	"github.com/pquerna/otp/totp"
)

func totpCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func startSession(t *testing.T, s *LocalUserService, userID int, verifiedAt int64) (*model.UserSession, string) {
	t.Helper()
	session := &model.UserSession{Id: userID, TwoFactorVerifiedAt: verifiedAt}
	token, err := s.CreateRefreshToken(session, SessionDevice{})
	if err != nil {
		t.Fatal(err)
	}
	return session, token
}

func TestSetup2FAStaysPendingUntilConfirmed(t *testing.T) {
	store := newMemStore(5)
	store.twofa[5] = &twofaRow{secret: "OLDSECRETOLDSECRET"}
	s := newLocalUserService(t, store)
	caller, callerToken := startSession(t, s, 5, 0)
	_, otherToken := startSession(t, s, 5, 0)

	secret, uri, err := s.Setup2FA(5)
	if err != nil || secret == "" || !strings.HasPrefix(uri, "otpauth://") {
		t.Fatalf("setup = %q %q %v", secret, uri, err)
	}
	if f := store.twofa[5]; f.secret != "OLDSECRETOLDSECRET" || f.pending != secret {
		t.Fatalf("the active secret must survive setup: %+v", f)
	}
	if codes, err := s.Confirm2FA(5, caller.SessionID, "000000"); codes != nil || err != nil || store.twofa[5].pending != secret {
		t.Fatalf("a wrong code activates nothing: %v %v", codes, err)
	}

	codes, err := s.Confirm2FA(5, caller.SessionID, totpCode(t, secret))
	if err != nil || len(codes) != 10 {
		t.Fatalf("confirm = %v %v", codes, err)
	}
	f := store.twofa[5]
	if f.secret != secret || f.pending != "" || f.lastStep != time.Now().Unix()/30 {
		t.Fatalf("activated row = %+v", f)
	}
	if store.tokens[sha256Hex(callerToken)].revoked || !store.tokens[sha256Hex(otherToken)].revoked {
		t.Fatal("only the caller's session survives")
	}
	if _, err := s.Confirm2FA(5, caller.SessionID, totpCode(t, secret)); !errors.Is(err, ErrTwoFactorNotSetUp) {
		t.Fatalf("nothing pending: %v", err)
	}
}

func TestBackupCodeWorksOnce(t *testing.T) {
	store := newMemStore(6)
	codes, stored, err := newBackupCodes()
	if err != nil {
		t.Fatal(err)
	}
	store.twofa[6] = &twofaRow{secret: "S", codes: stored}
	s := newLocalUserService(t, store)
	if ok, err := s.VerifyBackupCode(6, codes[3]); !ok || err != nil {
		t.Fatalf("first use = %v %v", ok, err)
	}
	if ok, _ := s.VerifyBackupCode(6, codes[3]); ok {
		t.Fatal("a backup code is single-use")
	}
	if ok, err := s.VerifyBackupCode(6, codes[4]); !ok || err != nil {
		t.Fatalf("another code = %v %v", ok, err)
	}
}

func TestVerify2FARefusesReplay(t *testing.T) {
	store := newMemStore(7)
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "keel", AccountName: "u"})
	store.twofa[7] = &twofaRow{secret: key.Secret()}
	s := newLocalUserService(t, store)
	code := totpCode(t, key.Secret())
	if ok, err := s.Verify2FA(7, code); !ok || err != nil {
		t.Fatalf("first use = %v %v", ok, err)
	}
	if _, err := s.Verify2FA(7, code); !errors.Is(err, ErrTwoFactorCodeUsed) {
		t.Fatalf("replay = %v", err)
	}
	store.twofa[7] = &twofaRow{}
	if _, err := s.Verify2FA(7, code); !errors.Is(err, ErrTwoFactorNotSetUp) {
		t.Fatalf("no authenticator = %v", err)
	}
}

func TestSecondFactorFollowsTheSession(t *testing.T) {
	store := newMemStore(8)
	s := newLocalUserService(t, store)
	_, verified := startSession(t, s, 8, 1_700_000_000)
	refreshed, err := s.ValidateRefreshToken(verified, SessionDevice{})
	if err != nil || refreshed.TwoFactorVerifiedAt != 1_700_000_000 {
		t.Fatalf("a refresh keeps the second factor: %+v %v", refreshed, err)
	}

	plain, token := startSession(t, s, 8, 0)
	if err := s.MarkSecondFactor(plain); err != nil || plain.TwoFactorVerifiedAt == 0 {
		t.Fatalf("mark = %+v %v", plain, err)
	}
	if refreshed, err := s.ValidateRefreshToken(token, SessionDevice{}); err != nil || refreshed.TwoFactorVerifiedAt != plain.TwoFactorVerifiedAt {
		t.Fatalf("marked session after refresh: %+v %v", refreshed, err)
	}
	if err := s.MarkSecondFactor(&model.UserSession{Id: 8, SessionID: 999}); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("unknown session = %v", err)
	}
}

func TestReset2FAIsRecordedAndEndsSessions(t *testing.T) {
	store := newMemStore(1, 9)
	store.twofa[9] = &twofaRow{secret: "S", codes: "c"}
	s := newLocalUserService(t, store)
	_, token := startSession(t, s, 9, 0)
	if err := s.Reset2FA(9, 9, "lost phone"); !errors.Is(err, ErrSelfAction) {
		t.Fatalf("own account = %v", err)
	}
	if err := s.Reset2FA(1, 9, "lost phone"); err != nil {
		t.Fatal(err)
	}
	if *store.twofa[9] != (twofaRow{}) || !store.tokens[sha256Hex(token)].revoked {
		t.Fatalf("second factor and sessions must be gone: %+v", store.twofa[9])
	}
	last := store.history[len(store.history)-1]
	if last[0] != 9 || last[2] != UserActivityTwoFactorReset || last[4] != "lost phone" || last[6] != 1 {
		t.Fatalf("history = %v", last)
	}
	if err := s.Reset2FA(1, 404, ""); !errors.Is(err, ErrAccountState) {
		t.Fatalf("unknown account = %v", err)
	}
}

func TestCheckDeletable(t *testing.T) {
	store := newMemStore(20, 21)
	store.holds[20] = true
	s := newLocalUserService(t, store)
	refusal := errors.New("open booking")
	s.Deletable = func(_ context.Context, userID int64) error {
		if userID == 21 {
			return refusal
		}
		return nil
	}
	if err := s.CheckDeletable(20); !errors.Is(err, ErrLegalHold) {
		t.Fatalf("held = %v", err)
	}
	if err := s.CheckDeletable(21); !errors.Is(err, refusal) {
		t.Fatalf("application refusal = %v", err)
	}
	s.Deletable = nil
	if err := s.CheckDeletable(21); err != nil {
		t.Fatal(err)
	}
}

func TestAfterDeletedRunsOnceCommitted(t *testing.T) {
	store := newMemStore(22, 23)
	s := newLocalUserService(t, store)
	var after []int64
	s.OnDeleted = append(s.OnDeleted, func(_ context.Context, _ port.TxQueryService, userID int64) error {
		if userID == 23 {
			return errDatabaseDown
		}
		return nil
	})
	s.AfterDeleted = append(s.AfterDeleted, func(_ context.Context, userID int64) error {
		if store.commits == 0 {
			t.Error("AfterDeleted ran before the commit")
		}
		after = append(after, userID)
		return nil
	})
	if err := s.DeleteAccount(22, ""); err != nil || store.count(qDeleteUserNotifications) != 1 {
		t.Fatalf("delete = %v, inbox deletes = %d", err, store.count(qDeleteUserNotifications))
	}
	if err := s.DeleteAccount(23, ""); !errors.Is(err, errDatabaseDown) {
		t.Fatalf("rolled back = %v", err)
	}
	if len(after) != 1 || after[0] != 22 {
		t.Fatalf("after = %v", after)
	}
}
