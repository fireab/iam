package httpapi

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/httpapi/apigen"
)

// auditExport is the file. It is sent page by page, each read in a
// transaction of its own, so neither the memory nor a database connection
// depends on its size or on how fast the caller reads.
type auditExport struct {
	ctx    context.Context
	format apigen.ExportAuditEventsParamsFormat
	first  []audit.Entry
	next   func(before int64) ([]audit.Entry, error)
}

// VisitExportAuditEventsResponse sends the file. Once it has begun, a failure
// can only be told by breaking off the answer, so that a part of the log
// never looks like the whole.
func (x auditExport) VisitExportAuditEventsResponse(w http.ResponseWriter) error {
	contentType, file := "application/json", eventFile(&jsonFile{w: w})
	if x.format == apigen.ExportAuditEventsParamsFormatCsv {
		contentType, file = "text/csv", &csvFile{w: csv.NewWriter(w)}
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="audit-events.`+string(x.format)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if err := x.send(w, file); err != nil {
		slog.WarnContext(x.ctx, "audit export broken off", "err", err)
		panic(http.ErrAbortHandler)
	}
	return nil
}

func (x auditExport) send(w http.ResponseWriter, file eventFile) error {
	conn := http.NewResponseController(w)
	if err := file.begin(); err != nil {
		return err
	}
	for page := x.first; ; {
		// The server's write timeout is for a whole answer. A test's writer has none.
		_ = conn.SetWriteDeadline(time.Now().Add(exportPageTimeout))
		for _, e := range page {
			if err := file.event(auditEvent(e)); err != nil {
				return err
			}
		}
		if len(page) < exportPage {
			return file.end()
		}
		if err := file.flush(); err != nil {
			return err
		}
		if err := conn.Flush(); err != nil {
			return err
		}
		var err error
		if page, err = x.next(page[len(page)-1].Seq); err != nil {
			return err
		}
	}
}

// eventFile is a file format of the export.
type eventFile interface {
	begin() error
	event(apigen.AuditEvent) error
	flush() error
	end() error
}

// jsonFile is one array.
type jsonFile struct {
	w    io.Writer
	some bool
}

func (f *jsonFile) begin() error { return f.write("[") }

func (f *jsonFile) event(e apigen.AuditEvent) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	separator := "\n"
	if f.some {
		separator = ",\n"
	}
	f.some = true
	return f.write(separator + string(b))
}

func (f *jsonFile) flush() error { return nil }
func (f *jsonFile) end() error   { return f.write("\n]\n") }

func (f *jsonFile) write(s string) error {
	_, err := io.WriteString(f.w, s)
	return err
}

var csvColumns = []string{"id", "occurred_at", "tenant_id", "actor_type", "actor_id", "action", "target_type", "target_id",
	"subject_account_id", "result", "reason", "ip", "user_agent", "details"}

// csvFile has a row for each event under a row of names.
type csvFile struct{ w *csv.Writer }

func (f *csvFile) begin() error { return f.w.Write(csvColumns) }

func (f *csvFile) event(e apigen.AuditEvent) error {
	details, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	var targetType, targetID string
	if t, err := e.Target.Get(); err == nil {
		targetType, targetID = t.Type, orEmpty(t.Id)
	}
	row := []string{e.Id, e.OccurredAt.Format(time.RFC3339Nano), orEmpty(e.TenantId), string(e.Actor.Type), orEmpty(e.Actor.Id), e.Action,
		targetType, targetID, orEmpty(e.SubjectAccountId), string(e.Result), orEmpty(e.Reason), orEmpty(e.Ip), orEmpty(e.UserAgent), string(details)}
	for i := range row {
		row[i] = plainCell(row[i])
	}
	return f.w.Write(row)
}

func (f *csvFile) flush() error {
	f.w.Flush()
	return f.w.Error()
}

func (f *csvFile) end() error { return f.flush() }

func orEmpty(v nullable.Nullable[string]) string {
	s, _ := v.Get() // null is an empty cell
	return s
}

// plainCell keeps a spreadsheet from running a cell as a formula: a caller
// chooses its own User-Agent. The quote before it makes the cell text.
func plainCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n", rune(s[0])) {
		return "'" + s
	}
	return s
}
