package notify

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/nauticana/keel/port"
)

// catalogStore lets the memStore bind another catalog, as a real transaction does.
type catalogStore struct{ *memStore }

func (c catalogStore) QueryService(string, map[string]string) port.QueryService { return c.memStore }

func TestEnqueueManyTxResolvesChannelsPerUserAndStaggers(t *testing.T) {
	store := newMemStore()
	q := newQueue(store)
	ctx := context.Background()
	if err := q.SetPreference(ctx, 2, "order", "email", false); err != nil {
		t.Fatal(err)
	}
	n, err := q.EnqueueManyTx(ctx, store, []int{1, 2, 3}, "order", Message{Title: "Hello"}, Spread{Per: 2, Every: time.Minute})
	if err != nil || n != 5 {
		t.Fatalf("n=%d err=%v, want 5 rows", n, err)
	}
	var got []string
	for _, r := range store.rows {
		got = append(got, string(rune('0'+r.userID))+r.channel+":"+string(rune('0'+r.delay/60)))
	}
	sort.Strings(got)
	want := []string{"1email:0", "1inbox:0", "2inbox:0", "3email:1", "3inbox:1"}
	if len(got) != len(want) {
		t.Fatalf("rows = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rows = %v, want %v", got, want)
		}
	}
}

func TestEnqueueManyTxExplicitChannelAndValidation(t *testing.T) {
	store := newMemStore()
	q := newQueue(store)
	ctx := context.Background()
	q.Addressable = func(_ context.Context, userID int, _ string) (bool, error) { return userID != 2, nil }
	n, err := q.EnqueueManyTx(ctx, store, []int{1, 2}, "order", Message{Title: "Hello", Channel: "sms"}, Spread{})
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v, want one reachable row", n, err)
	}
	for name, call := range map[string]func() (int, error){
		"no users": func() (int, error) { return q.EnqueueManyTx(ctx, store, nil, "order", Message{Title: "x"}, Spread{}) },
		"duplicate": func() (int, error) {
			return q.EnqueueManyTx(ctx, store, []int{1, 1}, "order", Message{Title: "x"}, Spread{})
		},
		"blank user": func() (int, error) {
			return q.EnqueueManyTx(ctx, store, []int{0}, "order", Message{Title: "x"}, Spread{})
		},
		"no title": func() (int, error) { return q.EnqueueManyTx(ctx, store, []int{1}, "order", Message{}, Spread{}) },
		"half spread": func() (int, error) {
			return q.EnqueueManyTx(ctx, store, []int{1}, "order", Message{Title: "x"}, Spread{Per: 1})
		},
		"negative per": func() (int, error) {
			return q.EnqueueManyTx(ctx, store, []int{1}, "order", Message{Title: "x"}, Spread{Per: -1, Every: time.Second})
		},
	} {
		if n, err := call(); !errors.Is(err, ErrInvalidMessage) || n != 0 {
			t.Errorf("%s: n=%d err=%v, want ErrInvalidMessage", name, n, err)
		}
	}
	if len(store.rows) != 1 {
		t.Fatalf("rows = %d, want only the first enqueue", len(store.rows))
	}
	store.failOn = qInsertMany
	if _, err := q.EnqueueManyTx(ctx, store, []int{1}, "order", Message{Title: "x"}, Spread{}); err == nil {
		t.Fatal("insert failure was not returned")
	}
}

func TestEraseUserTxDeletesOnlyThatUsersRows(t *testing.T) {
	store := newMemStore()
	q := newQueue(store)
	ctx := context.Background()
	if _, err := q.EnqueueManyTx(ctx, store, []int{1, 2}, "order", Message{Title: "Hello", Channel: "inbox"}, Spread{}); err != nil {
		t.Fatal(err)
	}
	if err := q.EraseUserTx(ctx, store, 1); !errors.Is(err, ErrTxCatalog) {
		t.Fatalf("transaction without a catalog: %v", err)
	}
	if err := q.EraseUserTx(ctx, catalogStore{store}, 1); err != nil {
		t.Fatal(err)
	}
	if len(store.rows) != 1 {
		t.Fatalf("rows = %d, want user 2's row only", len(store.rows))
	}
	for _, r := range store.rows {
		if r.userID != 2 {
			t.Fatalf("kept row of user %d", r.userID)
		}
	}
}
