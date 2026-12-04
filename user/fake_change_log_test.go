package user

import (
	"context"

	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

// fakeChangeLog records every change; err fails them.
type fakeChangeLog struct {
	port.TableLogger
	changes []*model.TableChangeLog
	err     error
}

func (f *fakeChangeLog) LogChange(_ context.Context, change *model.TableChangeLog) error {
	f.changes = append(f.changes, change)
	return f.err
}
