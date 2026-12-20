package notify

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/data"
	"github.com/nauticana/keel/port"
)

// Queue enqueues a notification as one pending row per resolved channel. A
// channel is resolved when the Message names it, or else when it is forced for
// the type, or the user enabled it, or it is one of the type's Channels and the
// user has not disabled it.
type Queue struct {
	DB port.DatabaseRepository
	// Channels lists the channels a type is delivered on unless the user opts out.
	Channels func(notificationType string) []string
	// ForcedChannels lists the channels a type is always delivered on, whatever the preferences.
	ForcedChannels func(notificationType string) []string
	// Addressable drops channels userID cannot be reached on, forced or not; nil keeps every channel.
	Addressable func(ctx context.Context, userID int, channel string) (bool, error)

	once sync.Once
	qs   port.QueryService
}

func (q *Queue) query(ctx context.Context) port.QueryService {
	q.once.Do(func() { q.qs = q.DB.GetQueryService(ctx, queries) })
	return q.qs
}

// Enqueue queues msg for userID in its own transaction and returns the ids of
// the created rows; none when every channel is opted out.
func (q *Queue) Enqueue(ctx context.Context, userID int, notificationType string, msg Message) ([]int64, error) {
	tx, err := q.DB.BeginTx(ctx, WriteQueries())
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = data.RollbackDetached(tx)
		}
	}()
	ids, err := q.EnqueueTx(ctx, tx, userID, notificationType, msg)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	committed = true
	return ids, nil
}

// EnqueueTx queues msg inside the caller's transaction, which must have merged
// WriteQueries(), so the notification commits atomically with a domain write.
func (q *Queue) EnqueueTx(ctx context.Context, tx port.TxQueryService, userID int, notificationType string, msg Message) ([]int64, error) {
	if userID <= 0 || notificationType == "" || msg.Title == "" {
		return nil, ErrInvalidMessage
	}
	channels, err := q.resolveChannels(ctx, tx, userID, notificationType, msg.Channel)
	if err != nil {
		return nil, err
	}
	dataJSON, partnerID, err := msg.columns()
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(channels))
	for _, channel := range channels {
		id := tx.GenID()
		if _, err := tx.Query(ctx, qInsert, id, userID, partnerID, notificationType, channel, msg.Title, common.NullIfEmpty(msg.Body), dataJSON); err != nil {
			return nil, fmt.Errorf("notify: insert %s notification: %w", channel, err)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// EnqueueManyTx queues msg for every user in userIDs inside the caller's
// transaction, which must have merged WriteQueries(), and returns the number of
// rows created. Preferences are read in one statement and the rows written in
// another; spread staggers when they become available, in userIDs order.
func (q *Queue) EnqueueManyTx(ctx context.Context, tx port.TxQueryService, userIDs []int, notificationType string, msg Message, spread Spread) (int, error) {
	if len(userIDs) == 0 || notificationType == "" || msg.Title == "" || !spread.valid() {
		return 0, ErrInvalidMessage
	}
	users := make([]int64, len(userIDs))
	seen := make(map[int]bool, len(userIDs))
	for i, id := range userIDs {
		if id <= 0 || seen[id] {
			return 0, ErrInvalidMessage
		}
		seen[id], users[i] = true, int64(id)
	}
	prefs := map[int][]channelPreference{}
	if msg.Channel == "" {
		res, err := tx.Query(ctx, qManyPreferences, users, notificationType)
		if err != nil {
			return 0, fmt.Errorf("notify: read preferences: %w", err)
		}
		for _, row := range res.Rows {
			user := int(common.AsInt64(row[0]))
			prefs[user] = append(prefs[user], channelPreference{common.AsString(row[1]), common.AsBool(row[2])})
		}
	}
	dataJSON, partnerID, err := msg.columns()
	if err != nil {
		return 0, err
	}
	var (
		ids, recipients []int64
		channels        []string
		delays          []float64
	)
	for i, userID := range userIDs {
		resolved := []string{msg.Channel}
		if msg.Channel == "" {
			resolved = q.typeChannels(notificationType, prefs[userID])
		}
		if resolved, err = q.reachable(ctx, userID, resolved); err != nil {
			return 0, err
		}
		for _, channel := range resolved {
			ids = append(ids, tx.GenID())
			recipients = append(recipients, users[i])
			channels = append(channels, channel)
			delays = append(delays, spread.delay(i))
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if _, err := tx.Query(ctx, qInsertMany, partnerID, notificationType, msg.Title, common.NullIfEmpty(msg.Body), dataJSON, ids, recipients, channels, delays); err != nil {
		return 0, fmt.Errorf("notify: insert notifications: %w", err)
	}
	return len(ids), nil
}

// EraseUserTx deletes userID's notifications inside the caller's transaction,
// which must implement port.TxQueryCatalog (ErrTxCatalog otherwise). It has the
// shape of an account-deletion step.
func (q *Queue) EraseUserTx(ctx context.Context, tx port.TxQueryService, userID int64) error {
	catalog, ok := tx.(port.TxQueryCatalog)
	if !ok {
		return ErrTxCatalog
	}
	if _, err := catalog.QueryService("notify", queries).Query(ctx, qEraseUser, userID); err != nil {
		return fmt.Errorf("notify: erase user %d: %w", userID, err)
	}
	return nil
}

func (q *Queue) resolveChannels(ctx context.Context, qs port.QueryService, userID int, notificationType, explicit string) ([]string, error) {
	if explicit != "" {
		return q.reachable(ctx, userID, []string{explicit})
	}
	res, err := qs.Query(ctx, qTypePreferences, userID, notificationType)
	if err != nil {
		return nil, fmt.Errorf("notify: read preferences: %w", err)
	}
	prefs := make([]channelPreference, len(res.Rows))
	for i, row := range res.Rows {
		prefs[i] = channelPreference{common.AsString(row[0]), common.AsBool(row[1])}
	}
	return q.reachable(ctx, userID, q.typeChannels(notificationType, prefs))
}

type channelPreference struct {
	channel string
	enabled bool
}

// typeChannels resolves a type's channels for a user with the given preferences.
func (q *Queue) typeChannels(notificationType string, prefs []channelPreference) []string {
	preferred := make(map[string]bool, len(prefs))
	var resolved []string
	add := func(channel string) {
		if channel != "" && !slices.Contains(resolved, channel) {
			resolved = append(resolved, channel)
		}
	}
	for _, p := range prefs {
		preferred[p.channel] = p.enabled
		if p.enabled {
			add(p.channel)
		}
	}
	if q.Channels != nil {
		for _, channel := range q.Channels(notificationType) {
			if enabled, set := preferred[channel]; !set || enabled {
				add(channel)
			}
		}
	}
	if q.ForcedChannels != nil {
		for _, channel := range q.ForcedChannels(notificationType) {
			add(channel)
		}
	}
	return resolved
}

func (q *Queue) reachable(ctx context.Context, userID int, channels []string) ([]string, error) {
	if q.Addressable == nil {
		return channels, nil
	}
	reachable := channels[:0]
	for _, channel := range channels {
		ok, err := q.Addressable(ctx, userID, channel)
		if err != nil {
			return nil, fmt.Errorf("notify: %s address for user %d: %w", channel, userID, err)
		}
		if ok {
			reachable = append(reachable, channel)
		}
	}
	return reachable, nil
}

// SetPreference records whether userID wants notificationType on channel. A
// forced channel is still delivered when disabled.
func (q *Queue) SetPreference(ctx context.Context, userID int, notificationType, channel string, enabled bool) error {
	if userID <= 0 || notificationType == "" || channel == "" {
		return ErrInvalidChannel
	}
	if _, err := q.query(ctx).Query(ctx, qSetPreference, userID, notificationType, channel, enabled); err != nil {
		return fmt.Errorf("notify: set preference: %w", err)
	}
	return nil
}

// Preferences returns every explicit preference userID has recorded.
func (q *Queue) Preferences(ctx context.Context, userID int) ([]Preference, error) {
	res, err := q.query(ctx).Query(ctx, qUserPreferences, userID)
	if err != nil {
		return nil, fmt.Errorf("notify: list preferences: %w", err)
	}
	out := make([]Preference, 0, len(res.Rows))
	for _, row := range res.Rows {
		out = append(out, Preference{
			NotificationType: common.AsString(row[0]),
			Channel:          common.AsString(row[1]),
			Enabled:          common.AsBool(row[2]),
		})
	}
	return out, nil
}
