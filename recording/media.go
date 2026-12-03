package recording

import (
	"context"
	"time"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/port"
)

const (
	MediaPending = "P"
	MediaReady   = "U"
	MediaFailed  = "X"
	MediaPurged  = "R"
)

type Media struct {
	ID          int64
	SessionID   int64
	Bucket      string
	ObjectKey   string
	ContentType string
	SizeBytes   int64
	Status      string
	CompletedAt time.Time // zero until the object is stored
}

// maxAttachName bounds the client file name kept in an attachment's object key.
const maxAttachName = 100

func loadMedia(ctx context.Context, qs port.QueryService, query string, args ...any) (*Media, error) {
	res, err := qs.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, ErrMediaNotFound
	}
	return mediaFromRow(res.Rows[0]), nil
}

func mediaFromRow(row []any) *Media {
	return &Media{ID: common.AsInt64(row[0]), SessionID: common.AsInt64(row[1]), Bucket: common.AsString(row[2]), ObjectKey: common.AsString(row[3]), ContentType: common.AsString(row[4]), SizeBytes: common.AsInt64(row[5]), Status: common.AsString(row[6]), CompletedAt: common.AsTime(row[7])}
}
