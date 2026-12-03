package storage

import "time"

// SignedUpload authorizes one PUT of an object straight to the provider. The
// client sends Headers with the body; the URL stops working at ExpiresAt.
type SignedUpload struct {
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	ExpiresAt time.Time         `json:"expiresAt"`
}

// ObjectInfo is what the provider recorded for a stored object.
type ObjectInfo struct {
	Size        int64
	ContentType string
}
