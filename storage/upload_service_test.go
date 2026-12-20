package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

type memoryStorage struct {
	ObjectStorage
	objects map[string][]byte
}

func (m *memoryStorage) PutObject(_ context.Context, key string, r io.Reader, _ string, _ map[string]string) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.objects[key] = b
	return nil
}

var pngHeader = []byte("\x89PNG\r\n\x1a\n")

func TestUploadServiceValidatesTypeAndSize(t *testing.T) {
	mem := &memoryStorage{objects: map[string][]byte{}}
	svc := &UploadService{Storage: mem, MaxBytes: 64, ContentTypes: []string{"image/png"}}
	ctx := context.Background()

	png := append(append([]byte{}, pngHeader...), bytes.Repeat([]byte{1}, 40)...)
	mediaType, err := svc.Upload(ctx, "k/ok.png", bytes.NewReader(png))
	if err != nil || mediaType != "image/png" || !bytes.Equal(mem.objects["k/ok.png"], png) {
		t.Fatalf("upload: %v %q", err, mediaType)
	}
	if _, err := svc.Upload(ctx, "k/x.txt", bytes.NewReader([]byte("plain text"))); !errors.Is(err, ErrContentTypeNotAllowed) {
		t.Fatalf("type err = %v", err)
	}
	big := append(append([]byte{}, pngHeader...), bytes.Repeat([]byte{1}, 100)...)
	if _, err := svc.Upload(ctx, "k/big.png", bytes.NewReader(big)); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("size err = %v", err)
	}
	if _, err := svc.Upload(ctx, "k/ok.png", bytes.NewReader(big)); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("overwrite size err = %v", err)
	}
	if _, stored := mem.objects["k/big.png"]; stored || !bytes.Equal(mem.objects["k/ok.png"], png) {
		t.Fatal("an oversized upload must store nothing and leave the existing object intact")
	}
}

type recordingScanner struct{ seen []byte }

func (s *recordingScanner) Scan(_ context.Context, content []byte) error {
	s.seen = content
	return nil
}

func TestUploadServiceTransform(t *testing.T) {
	mem := &memoryStorage{objects: map[string][]byte{}}
	scanner := &recordingScanner{}
	clean := append(append([]byte{}, pngHeader...), 9)
	svc := &UploadService{Storage: mem, Scanner: scanner, MaxBytes: 64, ContentTypes: []string{"image/png"},
		Transform: func(_ context.Context, mediaType string, _ []byte) ([]byte, error) {
			if mediaType != "image/png" {
				t.Errorf("media type = %q", mediaType)
			}
			return clean, nil
		}}
	ctx := context.Background()
	if _, err := svc.Upload(ctx, "k/a.png", bytes.NewReader(append(append([]byte{}, pngHeader...), 1, 2, 3))); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mem.objects["k/a.png"], clean) || !bytes.Equal(scanner.seen, clean) {
		t.Fatal("the transformed bytes must be scanned and stored")
	}

	refused := errors.New("refused")
	svc.Transform = func(context.Context, string, []byte) ([]byte, error) { return nil, refused }
	if _, err := svc.Upload(ctx, "k/b.png", bytes.NewReader(pngHeader)); !errors.Is(err, refused) {
		t.Fatalf("transform err = %v", err)
	}
	svc.Transform = func(context.Context, string, []byte) ([]byte, error) { return make([]byte, 65), nil }
	if _, err := svc.Upload(ctx, "k/b.png", bytes.NewReader(pngHeader)); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("grown output err = %v", err)
	}
	if _, stored := mem.objects["k/b.png"]; stored {
		t.Fatal("a refused upload must store nothing")
	}
}

func TestSanitizeFilename(t *testing.T) {
	for in, want := range map[string]string{
		"../../etc/passwd":    "passwd",
		`C:\docs\my file.pdf`: "my_file.pdf",
		".hidden":             "hidden",
		"":                    "file",
	} {
		if got := SanitizeFilename(in); got != want {
			t.Errorf("SanitizeFilename(%q) = %q, want %q", in, got, want)
		}
	}
}
