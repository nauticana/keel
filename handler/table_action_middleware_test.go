package handler

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/keeltest"
	"github.com/nauticana/keel/model"
)

func TestWrapTableActionRecordsWritesBeforeRunning(t *testing.T) {
	logger := &fakeTableLogger{}
	db := keeltest.NewDatabase("PARTNER_USER/END/partner_user")
	db.Tables = map[string]*model.TableDefinition{"partner_user": {TableName: "partner_user", LogChanges: true}}
	db.Changes = logger
	ran := 0
	route := WrapTableAction(db, nil, "PARTNER_USER", "END", "partner_user", func(http.ResponseWriter, *http.Request) { ran++ })
	call := func(method string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/partner_user/end", nil)
		r = r.WithContext(common.WithRequestID(r.Context(), "request-1"))
		stashSession(r, &model.UserSession{Id: 3, PartnerId: 7})
		w := httptest.NewRecorder()
		route(w, r)
		return w
	}
	call(http.MethodGet)
	if ran != 1 || len(logger.changes) != 0 {
		t.Fatalf("GET: ran %d, logged %d; a read is not recorded", ran, len(logger.changes))
	}
	call(http.MethodPost)
	want := model.TableChangeLog{TableName: "partner_user", Action: model.ChangeAction, ActionName: "END", PartnerID: 7, CreatedBy: 3}
	if ran != 2 || len(logger.changes) != 1 || logger.changes[0].TableName != want.TableName || logger.changes[0].Action != want.Action ||
		logger.changes[0].ActionName != want.ActionName || logger.changes[0].PartnerID != want.PartnerID || logger.changes[0].CreatedBy != want.CreatedBy || logger.changes[0].RequestID != "request-1" {
		t.Fatalf("POST: ran %d, logged %+v", ran, logger.changes)
	}
	logger.err = errors.New("pq: relation table_change_log does not exist")
	w := call(http.MethodPost)
	if ran != 2 || w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "table_change_log") {
		t.Fatalf("unrecorded action: ran %d, status %d, body %s", ran, w.Code, w.Body.String())
	}
	db.Changes = nil
	if w := call(http.MethodPost); ran != 2 || w.Code != http.StatusInternalServerError {
		t.Fatalf("no change log: ran %d, status %d; a logged table must refuse", ran, w.Code)
	}
	db.Tables["partner_user"].LogChanges = false
	call(http.MethodPost)
	if ran != 3 {
		t.Fatalf("unlogged table: ran %d, want the action to run unrecorded", ran)
	}
}
