package tablog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

// TableLoggerPgsql stores changes in table_change_log. Client is a pool or a
// transaction. The table holds no owner column, so an owner-scoped read finds
// nothing.
type TableLoggerPgsql struct {
	Client interface {
		QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	}
	Schema string
}

func (l *TableLoggerPgsql) Init() error { return nil }

func (l *TableLoggerPgsql) Close() {}

// WithTx returns the logger writing through tx, so a record commits with the
// change it describes.
func (l *TableLoggerPgsql) WithTx(tx pgx.Tx) *TableLoggerPgsql {
	return &TableLoggerPgsql{Client: tx, Schema: l.Schema}
}

func (l *TableLoggerPgsql) table() string {
	return pgx.Identifier{l.Schema, model.ChangeLogTable}.Sanitize()
}

// LogChange stores change and sets its ID.
func (l *TableLoggerPgsql) LogChange(ctx context.Context, change *model.TableChangeLog) error {
	oldData, err := json.Marshal(change.OldData)
	if err != nil {
		return fmt.Errorf("change log: encode old row: %w", err)
	}
	newData, err := json.Marshal(change.NewData)
	if err != nil {
		return fmt.Errorf("change log: encode new row: %w", err)
	}
	err = l.Client.QueryRow(ctx, `INSERT INTO `+l.table()+`
 (id, table_name, record_key, action, action_name, old_data, new_data, partner_id, created_by, request_id)
VALUES (nextval('table_change_log_seq'), $1, left(NULLIF($2, ''), 255), $3, NULLIF($4, ''), NULLIF($5, 'null'), NULLIF($6, 'null'),
 NULLIF($7::bigint, 0), NULLIF($8::bigint, 0), NULLIF($9, ''))
RETURNING id`,
		change.TableName, change.RecordKey, change.Action, change.ActionName, string(oldData), string(newData),
		change.PartnerID, change.CreatedBy, change.RequestID).Scan(&change.ID)
	if err != nil {
		return fmt.Errorf("change log: record %s %s: %w", change.TableName, change.Action, err)
	}
	return nil
}

func (l *TableLoggerPgsql) GetChange(ctx context.Context, id int64, partnerID int64, ownerID int) (*model.TableChangeLog, error) {
	if ownerID > 0 {
		return nil, port.ErrChangeNotFound
	}
	var c model.TableChangeLog
	var oldData, newData string
	err := l.Client.QueryRow(ctx, `
SELECT id, table_name, COALESCE(record_key, ''), action, COALESCE(action_name, ''), COALESCE(old_data, 'null'), COALESCE(new_data, 'null'),
       COALESCE(partner_id, 0), COALESCE(created_by, 0), COALESCE(request_id, ''), created_at
  FROM `+l.table()+` WHERE id = $1 AND ($2 = 0 OR partner_id = $2)`, id, partnerID).Scan(
		&c.ID, &c.TableName, &c.RecordKey, &c.Action, &c.ActionName, &oldData, &newData, &c.PartnerID, &c.CreatedBy, &c.RequestID, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, port.ErrChangeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("change log: read %d: %w", id, err)
	}
	if err := errors.Join(json.Unmarshal([]byte(oldData), &c.OldData), json.Unmarshal([]byte(newData), &c.NewData)); err != nil {
		return nil, fmt.Errorf("change log: decode %d: %w", id, err)
	}
	return &c, nil
}

var _ port.TableLogger = (*TableLoggerPgsql)(nil)
