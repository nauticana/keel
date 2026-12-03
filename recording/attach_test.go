package recording

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nauticana/keel/user"
)

// stoppedSession returns a consented single-participant session that was never captured.
func stoppedSession(t *testing.T, svc *Service, contextRef string) *Session {
	t.Helper()
	ctx := context.Background()
	s, err := svc.CreateSession(ctx, 1, contextRef, "", testPolicy, 1, []Participant{{1, "a"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Decide(ctx, s.ID, 1, true, user.ConsentRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Stop(ctx, s.ID, 1); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAttachMakesStoppedSessionReady(t *testing.T) {
	svc, store, _, stor := newService(t)
	ctx := context.Background()
	s := stoppedSession(t, svc, "ride:1")
	mediaID, upload, err := svc.BeginAttach(ctx, s.ID, 1, "../dash cam.mp4", "video/mp4", 2000)
	if err != nil {
		t.Fatal(err)
	}
	key := store.media[mediaID][3].(string)
	if !strings.HasPrefix(key, "recording/") || strings.Contains(key, "..") || !strings.HasSuffix(upload.URL, key) {
		t.Fatalf("key %q, url %q", key, upload.URL)
	}
	if _, err := svc.CompleteAttach(ctx, s.ID, 1, mediaID); !errors.Is(err, ErrMediaNotReady) {
		t.Fatalf("before upload: %v, want ErrMediaNotReady", err)
	}
	stor.uploaded[key], stor.types[key] = 2000, "video/mp4"
	media, err := svc.CompleteAttach(ctx, s.ID, 1, mediaID)
	if err != nil || media.Status != MediaReady {
		t.Fatalf("complete = %+v, %v", media, err)
	}
	if got := store.sessions[s.ID][4]; got != StatusReady {
		t.Errorf("session status %v, want ready", got)
	}
	if _, err := svc.CompleteAttach(ctx, s.ID, 1, mediaID); err != nil {
		t.Errorf("repeat complete: %v", err)
	}
}

func TestAttachRejectsMismatchedObject(t *testing.T) {
	svc, store, _, stor := newService(t)
	ctx := context.Background()
	s := stoppedSession(t, svc, "ride:1")
	mediaID, _, err := svc.BeginAttach(ctx, s.ID, 1, "a.mp4", "video/mp4", 2000)
	if err != nil {
		t.Fatal(err)
	}
	key := store.media[mediaID][3].(string)
	stor.uploaded[key], stor.types[key] = 9000, "video/mp4"
	if _, err := svc.CompleteAttach(ctx, s.ID, 1, mediaID); !errors.Is(err, ErrMediaMismatch) {
		t.Fatalf("oversize: %v, want ErrMediaMismatch", err)
	}
	if store.media[mediaID][6] != MediaFailed || len(stor.deleted) != 1 {
		t.Errorf("media %v, deleted %v", store.media[mediaID][6], stor.deleted)
	}
	if store.sessions[s.ID][4] != StatusStopped {
		t.Errorf("session moved to %v", store.sessions[s.ID][4])
	}
}

func TestBeginAttachRefuses(t *testing.T) {
	svc, _, consents, _ := newService(t)
	ctx := context.Background()
	s := stoppedSession(t, svc, "ride:1")
	cases := []struct {
		name        string
		actor       int
		contentType string
		size        int64
		want        error
	}{
		{"non-participant", 2, "video/mp4", 10, ErrForbidden},
		{"too large", 1, "video/mp4", 4097, ErrMediaTooLarge},
	}
	for _, c := range cases {
		if _, _, err := svc.BeginAttach(ctx, s.ID, c.actor, "a.mp4", c.contentType, c.size); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, _, err := svc.BeginAttach(ctx, s.ID, 1, "a.exe", "application/x-msdownload", 10); err == nil {
		t.Error("disallowed content type accepted")
	}
	consents.decisions[consentKey(1, EventRef(s.ID, 1))] = false
	if _, _, err := svc.BeginAttach(ctx, s.ID, 1, "a.mp4", "video/mp4", 10); !errors.Is(err, ErrConsentMissing) {
		t.Errorf("withdrawn consent: %v, want ErrConsentMissing", err)
	}
	live, _ := readySession(t, svc, "ride:2")
	if _, _, err := svc.BeginAttach(ctx, live.ID, 1, "a.mp4", "video/mp4", 10); !errors.Is(err, ErrInvalidState) {
		t.Errorf("recording session: %v, want ErrInvalidState", err)
	}
}

func TestReopenFailsUnfinishedAttachment(t *testing.T) {
	svc, store, _, _ := newService(t)
	ctx := context.Background()
	s := stoppedSession(t, svc, "ride:1")
	mediaID, _, err := svc.BeginAttach(ctx, s.ID, 1, "a.mp4", "video/mp4", 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reopen(ctx, s.ID, 1); err != nil {
		t.Fatal(err)
	}
	if store.media[mediaID][6] != MediaFailed {
		t.Errorf("pending attachment status %v, want failed", store.media[mediaID][6])
	}
	if _, err := svc.CompleteAttach(ctx, s.ID, 1, mediaID); !errors.Is(err, ErrInvalidState) {
		t.Errorf("complete after reopen: %v, want ErrInvalidState", err)
	}
}

func TestBeginAttachBoundsPending(t *testing.T) {
	svc, _, _, _ := newService(t)
	svc.MaxPendingAttach = 2
	ctx := context.Background()
	s := stoppedSession(t, svc, "ride:1")
	for range 2 {
		if _, _, err := svc.BeginAttach(ctx, s.ID, 1, "a.mp4", "video/mp4", 10); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := svc.BeginAttach(ctx, s.ID, 1, "a.mp4", "video/mp4", 10); !errors.Is(err, ErrAttachPending) {
		t.Errorf("third pending: %v, want ErrAttachPending", err)
	}
}
