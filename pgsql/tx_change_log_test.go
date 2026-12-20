package pgsql

import (
	"testing"

	"github.com/nauticana/keel/port"
	"github.com/nauticana/keel/tablog"
)

type otherLogger struct{ port.TableLogger }

// A transaction's change log writes through the transaction, so its records
// roll back with the write; a logger of another kind is handed back as is.
func TestTxChangeLogWritesThroughTheTransaction(t *testing.T) {
	pool := &tablog.TableLoggerPgsql{Schema: "app"}
	tx := &TxQueryServicePgsql{Changes: pool}
	bound, ok := tx.ChangeLog().(*tablog.TableLoggerPgsql)
	if !ok || bound == pool || bound.Schema != "app" {
		t.Fatalf("bound logger = %#v", tx.ChangeLog())
	}
	if scoped := tx.QueryService("", nil).(port.TxChangeLog).ChangeLog(); scoped == nil {
		t.Fatal("a catalog bound to the transaction loses its change log")
	}
	other := &otherLogger{}
	if got := (&TxQueryServicePgsql{Changes: other}).ChangeLog(); got != port.TableLogger(other) {
		t.Fatalf("custom logger = %#v", got)
	}
	if (&TxQueryServicePgsql{}).ChangeLog() != nil {
		t.Fatal("no change log configured must stay nil")
	}
}
