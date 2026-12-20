package data

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

// ChangeRecorder records rows written by named SQL in the change log, as the
// generic table writes record theirs.
type ChangeRecorder struct {
	DB port.DatabaseRepository
}

// Record logs one row a named write returned from RETURNING: its record key,
// then the old row image for an update, then the new one, the images as JSON
// text. It writes through tx when tx is a port.TxChangeLog, so the record
// commits with the write. A table that does not log changes records nothing.
func (c ChangeRecorder) Record(ctx context.Context, tx port.QueryService, tableName, action string, partnerID int64, actorID int, row []any) error {
	if table := c.DB.GetTableDefinition(tableName); table == nil || !table.LogChanges {
		return nil
	}
	logger := c.DB.ChangeLog()
	if bound, ok := tx.(port.TxChangeLog); ok {
		logger = bound.ChangeLog()
	}
	if logger == nil {
		return fmt.Errorf("change log: %s logs changes but no change log is configured", tableName)
	}
	if len(row) != 2 && len(row) != 3 {
		return fmt.Errorf("change log: %s returned %d columns, want 2 or 3", tableName, len(row))
	}
	change := &model.TableChangeLog{TableName: tableName, RecordKey: common.AsString(row[0]), Action: action,
		PartnerID: partnerID, CreatedBy: actorID, RequestID: common.RequestIDFromContext(ctx)}
	if len(row) == 3 {
		if err := json.Unmarshal([]byte(common.AsString(row[1])), &change.OldData); err != nil {
			return fmt.Errorf("change log: decode old %s row: %w", tableName, err)
		}
	}
	if err := json.Unmarshal([]byte(common.AsString(row[len(row)-1])), &change.NewData); err != nil {
		return fmt.Errorf("change log: decode %s row: %w", tableName, err)
	}
	return logger.LogChange(ctx, change)
}
