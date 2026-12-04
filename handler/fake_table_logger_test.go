package handler

import (
	"context"

	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

// fakeTableLogger records every change; err fails them.
type fakeTableLogger struct {
	port.TableLogger
	changes []*model.TableChangeLog
	err     error
}

func (f *fakeTableLogger) LogChange(_ context.Context, change *model.TableChangeLog) error {
	f.changes = append(f.changes, change)
	return f.err
}
