package port

import (
	"context"
	"errors"
	"time"

	"github.com/nauticana/keel/model"
)

// ErrChangeNotFound is returned for a missing id and for a row outside the
// caller's scope alike, so ids cannot be probed across partners.
var ErrChangeNotFound = errors.New("table change: not found")

// ChangeFilter narrows a FindChanges read. Zero values are unrestricted.
type ChangeFilter struct {
	TableName string
	RecordKey string
	Action    string
	CreatedBy int
	Begda     time.Time
	Endda     time.Time
}

// TableLogger is the audit store for row changes. Reads take the caller's
// scope as resolved by the table service — partnerID / ownerID with 0 meaning
// unrestricted, the same convention as TableService — and never return a row
// outside it. The logger does not resolve roles; the caller collapses
// global-role / bypass_scope into 0 before calling.
type TableLogger interface {
	Init() error
	LogChange(ctx context.Context, change *model.TableChangeLog) error
	GetChange(ctx context.Context, id int64, partnerID int64, ownerID int) (*model.TableChangeLog, error)
	Close()
}

// TxChangeLog is an optional transaction capability: the change log writing
// through the transaction, so a record commits with the change it describes.
// Nil when no change log is configured.
type TxChangeLog interface {
	ChangeLog() TableLogger
}

// ChangeQuerier is the optional query-style read side; the file logger does not implement it, so
// consumers that need it assert for it at composition time rather than fail on first read.
type ChangeQuerier interface {
	FindChanges(ctx context.Context, filter ChangeFilter, partnerID int64, ownerID int) ([]*model.TableChangeLog, error)
}
