/*
Copyright 2026 The Perkeep Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package importer

import (
	"archive/zip"
	"bufio"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"perkeep.org/pkg/auth"
	"perkeep.org/pkg/blob"
	"perkeep.org/pkg/schema"
	"perkeep.org/pkg/webserver"
)

const (
	ouraUploadName = "oura"
	ouraMaxZIPMiB  = 128
	ouraMaxCSVMiB  = 16
	ouraFormSlack  = 64 << 10
)

type ouraUploadPage struct {
	Title, Importers, Action string
	Secure                   bool
	MaxZIPMiB, MaxCSVMiB     int
	Error                    string
	Ref                      blob.Ref
}

func (h *Host) serveOuraUpload(w http.ResponseWriter, r *http.Request) {
	// Even direct Host users must authenticate as the owner. The discovery
	// token and scoped access listeners aren't appropriate for health exports.
	if !auth.AllowedUnscoped(r, auth.OpOwner) {
		http.Error(w, "owner authentication required for Oura uploads", http.StatusForbidden)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := ouraUploadPage{
		Title: "Oura export upload", Importers: h.ImporterBasePath(),
		Action:    h.ImporterBasePath() + ouraUploadName,
		Secure:    r.TLS != nil || webserver.TailscaleCtxKey.Value(r.Context()),
		MaxZIPMiB: ouraMaxZIPMiB, MaxCSVMiB: ouraMaxCSVMiB,
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		status, message := http.StatusOK, ""
		switch {
		case h.target == nil || h.health.ReadOnlyError() != nil:
			status, message = http.StatusServiceUnavailable, "Perkeep storage is not available for uploads."
		case !h.ouraUploadMu.TryLock():
			status, message = http.StatusTooManyRequests, "An Oura upload is already in progress."
		default:
			defer h.ouraUploadMu.Unlock()
			page.Ref, status, message = h.storeOuraUpload(w, r)
		}
		if message != "" {
			page.Error = message
			// Set the status after template headers but before the body.
			w.WriteHeader(status)
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.execTemplate(w, r, page)
}

// storeOuraUpload checks the entire upload before sending bytes to Perkeep.
// Use a private staging file instead of retaining a large export in memory.
func (h *Host) storeOuraUpload(w http.ResponseWriter, r *http.Request) (blob.Ref, int, string) {
	fail := func(status int, msg string) (blob.Ref, int, string) { return blob.Ref{}, status, msg }
	badForm := func(err error) (blob.Ref, int, string) {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return fail(http.StatusRequestEntityTooLarge, "The upload exceeds the size limit.")
		}
		return fail(http.StatusBadRequest, "Choose exactly one Oura export file and try again.")
	}
	r.Body = http.MaxBytesReader(w, r.Body, (ouraMaxZIPMiB<<20)+ouraFormSlack)
	parts, err := r.MultipartReader()
	if err != nil {
		return badForm(err)
	}
	part, err := parts.NextRawPart()
	if err != nil || part.FormName() != "export" || part.FileName() == "" ||
		part.Header.Get("Content-Transfer-Encoding") != "" {
		return badForm(err)
	}
	ext := strings.ToLower(filepath.Ext(part.FileName()))
	var limit int64
	switch ext {
	case ".zip":
		limit = ouraMaxZIPMiB << 20
	case ".csv":
		limit = ouraMaxCSVMiB << 20
	default:
		return fail(http.StatusUnsupportedMediaType, "Choose an Oura export with a .csv or .zip extension.")
	}
	f, err := os.CreateTemp("", "perkeep-oura-*")
	if err != nil {
		return fail(http.StatusInternalServerError, "Could not stage the export.")
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(part, limit+1))
	if n > limit {
		return fail(http.StatusRequestEntityTooLarge, "The export exceeds the size limit for its file type.")
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return badForm(err)
	}
	if _, ok := errors.AsType[*os.PathError](err); ok {
		return fail(http.StatusInternalServerError, "Could not stage the export.")
	}
	if err != nil {
		return badForm(err)
	}
	if _, err := parts.NextRawPart(); err != io.EOF {
		return badForm(err)
	}
	// Count any unread multipart epilogue against the total request limit.
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		return badForm(err)
	}

	if n == 0 {
		return fail(http.StatusUnprocessableEntity, "The export is empty.")
	}
	if ext == ".zip" {
		if !ouraValidZIP(f, n) {
			return fail(http.StatusUnprocessableEntity, "The file is not a supported ZIP container.")
		}
	} else if !ouraValidCSVText(io.NewSectionReader(f, 0, n)) {
		return fail(http.StatusUnprocessableEntity, "Upload a nonempty UTF-8 CSV export.")
	}
	// Do not put a potentially identifying local filename in a file schema.
	// The deterministic name also makes a repeated upload use the same ref.
	ref, err := schema.WriteFileFromReader(r.Context(), h.target, "oura-export"+ext, io.NewSectionReader(f, 0, n))
	if err != nil {
		return fail(http.StatusInternalServerError, "Could not store the export in Perkeep.")
	}
	return ref, http.StatusOK, ""
}

// ouraValidZIP validates the bounded ZIP directory and local header locations
// without opening members or claiming that their contents are valid.
func ouraValidZIP(src io.ReaderAt, size int64) bool {
	if checkZIPDirectory(src, size) != nil {
		return false
	}
	z, err := zip.NewReader(src, size)
	// Path safety for extraction is irrelevant here: no member is extracted.
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return false
	}
	hasFile := false
	for _, f := range z.File {
		offset, err := f.DataOffset()
		if err != nil || offset < 0 || offset > size || f.CompressedSize64 > uint64(size-offset) {
			return false
		}
		hasFile = hasFile || f.Mode().IsRegular()
	}
	return hasFile
}

// ouraValidCSVText is a text plausibility check, not row or schema validation.
// This accepts single-column CSV and leaves all original bytes intact.
func ouraValidCSVText(src io.Reader) bool {
	br := bufio.NewReader(src)
	hasText := false
	for {
		r, size, err := br.ReadRune()
		if err == io.EOF {
			return hasText
		}
		if err != nil || (r == utf8.RuneError && size == 1) ||
			(unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r') {
			return false
		}
		hasText = hasText || (!unicode.IsSpace(r) && r != '\ufeff')
	}
}

const ouraUploadTmpl = `
{{define "ouraUploadPage"}}
  {{template "pageTop" .}}
  <nav class="crumbs"><a href="{{.Importers}}">Importers</a> › Oura</nav>
  <h1>{{.Title}}</h1>
  <section class="card">
    <h2>Upload an export</h2>
    <p>Download your data in the Oura Membership Hub, then select a UTF-8 CSV (up to {{.MaxCSVMiB}} MiB) or ZIP (up to {{.MaxZIPMiB}} MiB). Perkeep stores the original bytes; it does not extract or import any records.</p>
    <p>Oura exports can contain sensitive health information. Only upload to a private Perkeep instance whose storage, backups, and replicas you trust.</p>
    {{if not .Secure}}<p class="warning">This connection is not HTTPS or marked as Tailscale. Do not upload a real export over an insecure connection.</p>{{end}}
    {{if .Error}}<p role="alert" class="warning">{{.Error}}</p>{{end}}
    {{if .Ref.Valid}}
      <div role="status">
        <p><strong>Uploaded, not imported.</strong> The original bytes were stored in Perkeep. No health records were parsed.</p>
        <p>Save this file reference to retrieve the original later. This page does not keep a list of uploads.</p>
        <p>File reference: <code>{{.Ref}}</code></p>
      </div>
    {{end}}
    <form method="post" action="{{.Action}}" enctype="multipart/form-data">
      <label for="oura-export">Oura export file</label>
      <input type="file" id="oura-export" name="export" accept=".csv,.zip" required>
      <div class="actions"><button type="submit" class="primary">Upload export</button></div>
    </form>
  </section>
  {{template "pageBottom"}}
{{end}}
`
