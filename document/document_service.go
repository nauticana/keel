package document

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nauticana/keel/approval"
	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/data"
	"github.com/nauticana/keel/dms"
	"github.com/nauticana/keel/port"
	"github.com/nauticana/keel/scan"
	"github.com/nauticana/keel/storage"
)

const (
	maxTitle    = 200
	maxLanguage = 8
)

// DocumentService stores partner documents: the file goes to the repository
// its document_type names as a one-component dms document, the record to
// partner_document. Objects are written first, then the row; a failed row
// removes the objects. The row and any supersession change in one transaction.
type DocumentService struct {
	DB      port.DatabaseRepository
	Repos   *dms.ContentRepositoryService
	Docs    *dms.ContentDocumentService
	Scanner scan.ContentScanner // optional
	// Policy decides whether an uploader may review their own document; nil
	// refuses every self-review.
	Policy SeparationPolicy
	// Hooks are keyed by document type.
	Hooks map[string]Hooks
	// DefaultHooks run for a type without an entry in Hooks.
	DefaultHooks Hooks

	once sync.Once
	qs   port.QueryService
}

func (s *DocumentService) query(ctx context.Context) port.QueryService {
	s.once.Do(func() { s.qs = s.DB.GetQueryService(ctx, queries) })
	return s.qs
}

func (s *DocumentService) hooksFor(documentType string) Hooks {
	if hooks, ok := s.Hooks[documentType]; ok {
		return hooks
	}
	return s.DefaultHooks
}

func nullableID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func (s *DocumentService) documentType(ctx context.Context, id string) (*DocumentType, error) {
	res, err := s.query(ctx).Query(ctx, qGetType, id)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrUnknownType, id)
	}
	return documentTypeFromRow(id, res.Rows[0]), nil
}

// checkTenant refuses a repository owned by another partner.
func (s *DocumentService) checkTenant(ctx context.Context, contRepID string, partnerID int64) error {
	res, err := s.query(ctx).Query(ctx, qRepositoryOwner, contRepID)
	if err != nil {
		return err
	}
	if len(res.Rows) == 0 {
		return fmt.Errorf("%w: %s", dms.ErrRepositoryNotFound, contRepID)
	}
	if owner, ok := common.AsInt64OK(res.Rows[0][0]); ok && owner != partnerID {
		return fmt.Errorf("%w: %s", ErrTenantMismatch, contRepID)
	}
	return nil
}

// Store writes a new version of a document of up.DocumentType. It starts
// pending when the type requires review, otherwise approved, superseding the
// previous approved version.
func (s *DocumentService) Store(ctx context.Context, up Upload) (*PartnerDocument, error) {
	if up.PartnerID == 0 || up.Body == nil {
		return nil, fmt.Errorf("document: partner and body are required")
	}
	subject, err := up.Subject.normalized()
	if err != nil {
		return nil, err
	}
	if len(up.Language) > maxLanguage {
		return nil, fmt.Errorf("%w: language exceeds %d characters", ErrInvalidUpload, maxLanguage)
	}
	typ, err := s.documentType(ctx, up.DocumentType)
	if err != nil {
		return nil, err
	}
	if err := s.checkTenant(ctx, typ.ContRepID, up.PartnerID); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(up.Body, typ.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("document: read upload: %w", err)
	}
	if int64(len(raw)) > typ.MaxBytes {
		return nil, ErrTooLarge
	}
	mediaType, err := sniff(raw, typ.MediaTypes)
	if err != nil {
		return nil, err
	}
	if s.Scanner != nil {
		if err := s.Scanner.Scan(ctx, raw); err != nil {
			return nil, err
		}
	}

	qs := s.query(ctx)
	doc := &PartnerDocument{
		ID: qs.GenID(), ContRepID: typ.ContRepID, PartnerID: up.PartnerID, Subject: subject, DocumentType: typ.ID,
		Title: common.TruncateRunes(strings.TrimSpace(up.Title), maxTitle), FileName: common.TruncateRunes(storage.SanitizeFilename(up.FileName), maxTitle),
		DocumentNumber: up.DocumentNumber, ExpiresOn: up.ExpiresOn, Language: up.Language, OriginIP: up.OriginIP, UploadedBy: up.UploadedBy,
		Status: StatusApproved,
	}
	doc.DocKey = strconv.FormatInt(doc.ID, 10)
	if doc.Title == "" {
		doc.Title = doc.FileName
	}
	if typ.RequiresReview {
		doc.Status = StatusPending
	}
	comp := dms.ComponentInput{ID: DataComponent, ContentType: mediaType, Body: bytes.NewReader(raw)}
	if err := s.Docs.Create(ctx, doc.ContRepID, doc.DocKey, dms.DocProtServerSetting, []dms.ComponentInput{comp}); !dms.Succeeded(err) {
		return nil, err
	}
	if err := s.insert(ctx, doc, typ); err != nil {
		_ = s.Docs.Delete(ctx, doc.ContRepID, doc.DocKey)
		return nil, err
	}
	return doc, nil
}

func (s *DocumentService) insert(ctx context.Context, doc *PartnerDocument, typ *DocumentType) error {
	return s.transact(ctx, func(tx port.TxQueryService) error {
		if err := s.lockGroup(ctx, tx, doc); err != nil {
			return err
		}
		next, err := tx.Query(ctx, qNextVersion, doc.PartnerID, doc.DocumentType, doc.userArg(), doc.keyArg())
		if err != nil {
			return err
		}
		doc.VersionNo = common.AsInt32(next.Rows[0][0])
		var expires any
		if !doc.ExpiresOn.IsZero() {
			expires = doc.ExpiresOn
		}
		if _, err := tx.Query(ctx, qInsert, doc.ID, doc.ContRepID, doc.DocKey, doc.PartnerID, doc.DocumentType, doc.userArg(),
			doc.Title, doc.FileName, doc.VersionNo, doc.DocumentNumber, expires, doc.OriginIP, nullableID(doc.UploadedBy), doc.Status,
			doc.keyArg(), common.NullIfEmpty(doc.Language)); err != nil {
			return err
		}
		if doc.Status == StatusApproved && typ.Supersedes {
			if err := s.supersede(ctx, tx, doc); err != nil {
				return err
			}
		}
		if stored := s.hooksFor(doc.DocumentType).Stored; stored != nil {
			return stored(ctx, tx, doc)
		}
		return nil
	})
}

func (s *DocumentService) transact(ctx context.Context, fn func(port.TxQueryService) error) error {
	tx, err := s.DB.BeginTx(ctx, queries)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = data.RollbackDetached(tx)
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

// lockGroup serializes writers of one (partner, type, subject) group for the
// transaction, so two concurrent approvals cannot both end approved. A row
// lock cannot do this: the rows that must exclude each other are still
// pending, or not inserted yet.
func (s *DocumentService) lockGroup(ctx context.Context, tx port.TxQueryService, doc *PartnerDocument) error {
	_, err := tx.Query(ctx, qLockGroup, doc.PartnerID, doc.DocumentType, doc.userArg(), doc.keyArg())
	return err
}

// supersede retires the other approved document of the group.
func (s *DocumentService) supersede(ctx context.Context, tx port.TxQueryService, doc *PartnerDocument) error {
	_, err := tx.Query(ctx, qSupersede, doc.PartnerID, doc.DocumentType, doc.userArg(), doc.keyArg(), doc.ID)
	return err
}

func (s *DocumentService) lock(ctx context.Context, tx port.TxQueryService, partnerID, id int64) (*PartnerDocument, error) {
	res, err := tx.Query(ctx, qLock, partnerID, id)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, fmt.Errorf("%w: %d", ErrNotFound, id)
	}
	return documentFromRow(res.Rows[0]), nil
}

// Review approves or rejects a pending document. The uploader is refused
// with approval.ErrSeparation unless Policy allows a single person for the
// type, and an approval must pass the type's Approve hook. An approval
// supersedes the previously approved version of the same type and subject in
// the same transaction, unless the type keeps every approved document.
func (s *DocumentService) Review(ctx context.Context, partnerID, id, reviewerID int64, approve bool, notes string) error {
	doc, err := s.Get(ctx, partnerID, id)
	if err != nil {
		return err
	}
	if doc.Status != StatusPending {
		return fmt.Errorf("%w: %d is %s", ErrInvalidState, id, doc.Status)
	}
	if err := s.requireSeparation(ctx, doc, reviewerID); err != nil {
		return err
	}
	hooks := s.hooksFor(doc.DocumentType)
	if approve && hooks.Approve != nil {
		content, _, err := s.Docs.Read(ctx, doc.ContRepID, doc.DocKey, DataComponent)
		if err != nil {
			return err
		}
		if err := hooks.Approve(ctx, doc, content); err != nil {
			return err
		}
	}
	typ, err := s.documentType(ctx, doc.DocumentType)
	if err != nil {
		return err
	}
	return s.transact(ctx, func(tx port.TxQueryService) error {
		doc, err := s.lock(ctx, tx, partnerID, id)
		if err != nil {
			return err
		}
		if doc.Status != StatusPending {
			return fmt.Errorf("%w: %d is %s", ErrInvalidState, id, doc.Status)
		}
		status := StatusRejected
		if approve {
			status = StatusApproved
			if err := s.lockGroup(ctx, tx, doc); err != nil {
				return err
			}
			if typ.Supersedes {
				if err := s.supersede(ctx, tx, doc); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Query(ctx, qSetReview, status, reviewerID, notes, id); err != nil {
			return err
		}
		doc.Status, doc.ReviewerID, doc.ReviewedAt, doc.ReviewerNotes = status, reviewerID, time.Now(), notes
		if hooks.Publish {
			if err := doc.publish(ctx, tx); err != nil {
				return err
			}
		}
		if hooks.Reviewed != nil {
			return hooks.Reviewed(ctx, tx, doc)
		}
		return nil
	})
}

func (s *DocumentService) requireSeparation(ctx context.Context, doc *PartnerDocument, reviewerID int64) error {
	if s.Policy == nil {
		if reviewerID == doc.UploadedBy {
			return fmt.Errorf("%w: %s", approval.ErrSeparation, doc.DocumentType)
		}
		return nil
	}
	return s.Policy.RequireSeparation(ctx, doc.PartnerID, doc.DocumentType, doc.UploadedBy, reviewerID)
}

// Retire withdraws a document without a replacement. The row leaves the
// lists; RetentionSweeper deletes the objects later.
func (s *DocumentService) Retire(ctx context.Context, partnerID, id int64) error {
	return s.transact(ctx, func(tx port.TxQueryService) error {
		doc, err := s.lock(ctx, tx, partnerID, id)
		if err != nil {
			return err
		}
		if doc.Status == StatusRetired {
			return fmt.Errorf("%w: %d is already retired", ErrInvalidState, id)
		}
		_, err = tx.Query(ctx, qRetire, id)
		return err
	})
}

// Get returns the document; a purged one (its objects deleted by the
// RetentionSweeper) is ErrNotFound.
func (s *DocumentService) Get(ctx context.Context, partnerID, id int64) (*PartnerDocument, error) {
	res, err := s.query(ctx).Query(ctx, qGet, partnerID, id)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, fmt.Errorf("%w: %d", ErrNotFound, id)
	}
	return unpurged(documentFromRow(res.Rows[0]))
}

func unpurged(doc *PartnerDocument) (*PartnerDocument, error) {
	if !doc.PurgedAt.IsZero() {
		return nil, fmt.Errorf("%w: %d is purged", ErrNotFound, doc.ID)
	}
	return doc, nil
}

// Read returns the document and its content; Content carries the component attributes.
func (s *DocumentService) Read(ctx context.Context, partnerID, id int64) (*PartnerDocument, []byte, error) {
	doc, err := s.Get(ctx, partnerID, id)
	if err != nil {
		return nil, nil, err
	}
	content, comp, err := s.Docs.Read(ctx, doc.ContRepID, doc.DocKey, DataComponent)
	if err != nil {
		return nil, nil, err
	}
	doc.Content = comp
	return doc, content, nil
}

// Open streams the document's content.
func (s *DocumentService) Open(ctx context.Context, partnerID, id int64) (*PartnerDocument, io.ReadCloser, error) {
	doc, err := s.Get(ctx, partnerID, id)
	if err != nil {
		return nil, nil, err
	}
	r, err := s.Docs.Open(ctx, doc.ContRepID, doc.DocKey, DataComponent)
	if err != nil {
		return nil, nil, err
	}
	return doc, r, nil
}

// SignedURL mints a short-lived read URL for the document's content.
func (s *DocumentService) SignedURL(ctx context.Context, partnerID, id int64, expirySeconds int) (string, error) {
	doc, err := s.Get(ctx, partnerID, id)
	if err != nil {
		return "", err
	}
	repo, err := s.Repos.Get(ctx, doc.ContRepID)
	if err != nil {
		return "", err
	}
	return repo.Storage.GetSignedURL(ctx, repo.Key(doc.DocKey, DataComponent), expirySeconds)
}

func (s *DocumentService) list(ctx context.Context, name string, args ...any) ([]*PartnerDocument, error) {
	res, err := s.query(ctx).Query(ctx, name, args...)
	if err != nil {
		return nil, err
	}
	docs := make([]*PartnerDocument, 0, len(res.Rows))
	for _, r := range res.Rows {
		docs = append(docs, documentFromRow(r))
	}
	return docs, nil
}

// ListByPartner returns every non-retired document of the partner.
func (s *DocumentService) ListByPartner(ctx context.Context, partnerID int64) ([]*PartnerDocument, error) {
	return s.list(ctx, qListByPartner, partnerID)
}

// ListBySubject returns every non-retired document about one subject of the partner.
func (s *DocumentService) ListBySubject(ctx context.Context, partnerID int64, subject Subject) ([]*PartnerDocument, error) {
	return s.list(ctx, qListBySubject, partnerID, subject.userArg(), subject.keyArg())
}

// ByVersion resolves a document the way clients address it: subject, type and version.
func (s *DocumentService) ByVersion(ctx context.Context, partnerID int64, subject Subject, documentType string, versionNo int) (*PartnerDocument, error) {
	docs, err := s.list(ctx, qByVersion, partnerID, documentType, versionNo, subject.userArg(), subject.keyArg())
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("%w: %s v%d", ErrNotFound, documentType, versionNo)
	}
	return unpurged(docs[0])
}

// Latest returns the newest non-retired version of every type for a subject,
// the basis of a "missing / pending / rejected" summary.
func (s *DocumentService) Latest(ctx context.Context, partnerID int64, subject Subject) ([]*PartnerDocument, error) {
	return s.list(ctx, qLatest, partnerID, subject.userArg(), subject.keyArg())
}

// ReviewedBy returns the documents a reviewer decided, newest first.
func (s *DocumentService) ReviewedBy(ctx context.Context, partnerID, reviewerID int64) ([]*PartnerDocument, error) {
	return s.list(ctx, qReviewedBy, partnerID, reviewerID)
}

// Pending is the partner's review queue, oldest upload first.
func (s *DocumentService) Pending(ctx context.Context, partnerID int64) ([]*PartnerDocument, error) {
	return s.list(ctx, qPending, partnerID)
}

// Approved returns the approved document of a type for a subject, or ErrNotFound.
func (s *DocumentService) Approved(ctx context.Context, partnerID int64, subject Subject, documentType string) (*PartnerDocument, error) {
	docs, err := s.list(ctx, qApproved, partnerID, documentType, subject.userArg(), subject.keyArg())
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("%w: no approved %s", ErrNotFound, documentType)
	}
	return docs[0], nil
}
