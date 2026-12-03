package storage

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/nauticana/keel/config"
)

func TestGetSignedURLRefusesExpiry(t *testing.T) {
	for _, s := range []ObjectStorage{&StorageS3{}, &StorageGCS{}, &StorageAzure{}} {
		for _, seconds := range []int{0, -1, MaxSignedURLSeconds + 1} {
			if _, err := s.GetSignedURL(context.Background(), "k", seconds); !errors.Is(err, ErrInvalidExpiry) {
				t.Errorf("%T %d: %v, want ErrInvalidExpiry", s, seconds, err)
			}
		}
	}
}

func TestAzureSignedURLStartsInThePast(t *testing.T) {
	saved := config.Config().StorageClockSkew
	t.Cleanup(func() { config.Config().StorageClockSkew = saved })
	config.Config().StorageClockSkew = 5 * time.Minute
	key, err := azblob.NewSharedKeyCredential("acct", base64.StdEncoding.EncodeToString([]byte("secret")))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&StorageAzure{sharedKey: key, name: "c", url: "https://acct.blob.core.windows.net"}).GetSignedURL(context.Background(), "k", MaxSignedURLSeconds)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	start, err := time.Parse(time.RFC3339, u.Query().Get("st"))
	if err != nil {
		t.Fatal(err)
	}
	expiry, err := time.Parse(time.RFC3339, u.Query().Get("se"))
	if err != nil {
		t.Fatal(err)
	}
	if skew := time.Since(start); skew < 5*time.Minute-time.Second || skew > 5*time.Minute+time.Minute {
		t.Errorf("start %v is %v in the past, want 5m", start, skew)
	}
	if interval := expiry.Sub(start); interval > MaxSignedURLSeconds*time.Second {
		t.Errorf("SAS interval = %v, exceeds Azure's 7-day limit", interval)
	}
}

func TestGetSignedUploadURLRefusesExpiry(t *testing.T) {
	for _, s := range []ObjectStorage{&StorageS3{}, &StorageGCS{}, &StorageAzure{}} {
		if _, err := s.GetSignedUploadURL(context.Background(), "k", "video/mp4", 0); !errors.Is(err, ErrInvalidExpiry) {
			t.Errorf("%T: %v, want ErrInvalidExpiry", s, err)
		}
	}
}

func TestAzureSignedUploadURLIsCreateOnly(t *testing.T) {
	key, err := azblob.NewSharedKeyCredential("acct", base64.StdEncoding.EncodeToString([]byte("secret")))
	if err != nil {
		t.Fatal(err)
	}
	up, err := (&StorageAzure{sharedKey: key, name: "c", url: "https://acct.blob.core.windows.net"}).GetSignedUploadURL(context.Background(), "a/b.mp4", "video/mp4", 600)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(up.URL)
	if sp := u.Query().Get("sp"); sp != "c" {
		t.Errorf("permissions = %q, want c", sp)
	}
	if up.Headers["x-ms-blob-type"] != "BlockBlob" || up.Headers["Content-Type"] != "video/mp4" || up.Headers["If-None-Match"] != "*" {
		t.Errorf("headers = %v", up.Headers)
	}
	if d := time.Until(up.ExpiresAt); d < 9*time.Minute || d > 10*time.Minute {
		t.Errorf("expires in %v, want 10m", d)
	}
}

func TestS3SignedUploadURLSignsCreateOnly(t *testing.T) {
	client := s3.New(s3.Options{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("id", "secret", "")})
	up, err := (&StorageS3{presignClient: s3.NewPresignClient(client), bucket: "b"}).GetSignedUploadURL(context.Background(), "a/b.mp4", "video/mp4", 600)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(up.URL)
	signed := u.Query().Get("X-Amz-SignedHeaders")
	if !strings.Contains(signed, "if-none-match") || !strings.Contains(signed, "content-type") {
		t.Errorf("signed headers = %q, want content-type and if-none-match", signed)
	}
	if up.Headers["If-None-Match"] != "*" {
		t.Errorf("headers = %v", up.Headers)
	}
}
