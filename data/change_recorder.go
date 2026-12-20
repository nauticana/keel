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
// text.
func (c ChangeRecorder) Record(ctx context.Context, tx port.QueryService, tableName, action string, partnerID int64, actorID int, row []any) error {
	if !c.logs(tableName) {
		return nil
	}
	if len(row) != 2 && len(row) != 3 {
		return fmt.Errorf("change log: %s returned %d columns, want 2 or 3", tableName, len(row))
	}
	change := model.TableChangeLog{TableName: tableName, RecordKey: common.AsString(row[0]), Action: action,
		PartnerID: partnerID, CreatedBy: actorID}
	if len(row) == 3 {
		if err := json.Unmarshal([]byte(common.AsString(row[1])), &change.OldData); err != nil {
			return fmt.Errorf("change log: decode old %s row: %w", tableName, err)
		}
	}
	if err := json.Unmarshal([]byte(common.AsString(row[len(row)-1])), &change.NewData); err != nil {
		return fmt.Errorf("change log: decode %s row: %w", tableName, err)
	}
	return c.RecordChange(ctx, tx, change)
}

// RecordChange logs a change built by the caller. It writes through tx when tx
// is a port.TxChangeLog, so the record commits with the write. An unset actor
// or request id comes from ctx. A table that does not log changes records nothing.
func (c ChangeRecorder) RecordChange(ctx context.Context, tx port.QueryService, change model.TableChangeLog) error {
	if !c.logs(change.TableName) {
		return nil
	}
	logger := c.DB.ChangeLog()
	if bound, ok := tx.(port.TxChangeLog); ok {
		logger = bound.ChangeLog()
	}
	if logger == nil {
		return fmt.Errorf("change log: %s logs changes but no change log is configured", change.TableName)
	}
	if change.CreatedBy == 0 {
		userID, _ := ctx.Value(common.UserID).(int64)
		change.CreatedBy = int(userID)
	}
	if change.RequestID == "" {
		change.RequestID = common.RequestIDFromContext(ctx)
	}
	return logger.LogChange(ctx, &change)
}

func (c ChangeRecorder) logs(tableName string) bool {
	table := c.DB.GetTableDefinition(tableName)
	return table != nil && table.LogChanges
}
