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
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"perkeep.org/internal/httputil"
	"perkeep.org/pkg/auth"
	"perkeep.org/pkg/blob"
	"perkeep.org/pkg/blobserver/memory"
	"perkeep.org/pkg/schema"
)

const ouraTestPath = "/base/custom-imports/oura"

func ouraTestHost(t *testing.T) (*Host, *memory.Storage, http.Handler) {
	t.Helper()
	auth.SetMode(auth.NewBasicAuth("owner", "test-password"))
	t.Cleanup(func() { auth.SetMode(auth.None{}) })
	store := new(memory.Storage)
	h, err := NewHost(HostConfig{BaseURL: "https://canonical.example/base", Prefix: "/custom-imports/", Target: store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h, store, &httputil.PrefixHandler{Prefix: "/base/custom-imports/", Handler: h}
}

func ouraRequest(t *testing.T, filename string, data []byte, extra, truncated bool) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mp := multipart.NewWriter(&body)
	f, err := mp.CreateFormFile("export", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if extra {
		if err := mp.WriteField("unrelated", "second part"); err != nil {
			t.Fatal(err)
		}
	}
	if !truncated {
		if err := mp.Close(); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest("POST", "https://vpn.example"+ouraTestPath, &body)
	r.Header.Set("Content-Type", mp.FormDataContentType())
	r.SetBasicAuth("owner", "test-password")
	return r
}

func ouraZipFixture(t *testing.T, payload []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	f, err := z.Create("synthetic.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestOuraUploadPreservesBytes(t *testing.T) {
	_, store, handler := ouraTestHost(t)
	csv := []byte("\ufeffsynthetic-id,value\r\nexample,\"test, ☃\"\r\n")
	receipt := regexp.MustCompile(`File reference: <code>([^<]+)</code>`)
	for _, tc := range []struct {
		ext  string
		data []byte
	}{
		{"csv", csv},
		{"zip", ouraZipFixture(t, csv)},
	} {
		upload := func(filename string) blob.Ref {
			t.Helper()
			r := ouraRequest(t, filename, tc.data, false, false)
			r.Header.Set("Origin", "https://vpn.example")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(body, "Uploaded, not imported.") ||
				strings.Contains(body, "sensitive-filename") || w.Header().Get("Cache-Control") != "no-store" ||
				w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Location") != "" {
				t.Fatalf("unexpected receipt (%d) %s", w.Code, body)
			}
			groups := receipt.FindStringSubmatch(body)
			if len(groups) != 2 {
				t.Fatalf("missing file ref in receipt: %s", body)
			}
			ref, ok := blob.Parse(groups[1])
			if !ok {
				t.Fatalf("invalid file ref: %s", groups[1])
			}
			return ref
		}
		ref := upload("sensitive-filename." + strings.ToUpper(tc.ext))
		reader, err := schema.NewFileReader(t.Context(), store, ref)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || !bytes.Equal(data, tc.data) || reader.FileName() != "oura-export."+tc.ext {
			t.Fatalf("file data or canonical filename differs: %v, %q", err, reader.FileName())
		}
		count := store.NumBlobs()
		if got := upload("renamed." + tc.ext); got != ref || store.NumBlobs() != count {
			t.Errorf("repeat upload changed receipt or blob count: %v, %d; want %v, %d", got, store.NumBlobs(), ref, count)
		}
	}
}

func TestOuraUploadPageAndAuthorization(t *testing.T) {
	h, store, handler := ouraTestHost(t)
	root := httptest.NewRequest("GET", "https://vpn.example/base/custom-imports/", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, root)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `href="`+ouraTestPath+`">Oura</a>`) {
		t.Fatalf("Oura upload missing from Importers: %d %s", w.Code, w.Body)
	}
	for _, method := range []string{"GET", "HEAD", "POST"} {
		for _, credential := range []string{"", "Token " + auth.DiscoveryToken(), "scoped grant"} {
			r := httptest.NewRequest(method, "https://vpn.example"+ouraTestPath, nil)
			if credential == "scoped grant" {
				r = r.WithContext(auth.GrantCtxKey.WithValue(r.Context(), auth.OpOwner))
			} else {
				r.Header.Set("Authorization", credential)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "test-password") {
				t.Errorf("%s by non-owner = %d, want safe 403", method, w.Code)
			}
		}
	}
	r := httptest.NewRequest("GET", "https://vpn.example"+ouraTestPath+"/", nil)
	r.SetBasicAuth("owner", "test-password")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	for _, want := range []string{`action="` + ouraTestPath + `"`, `accept=".csv,.zip"`, `enctype="multipart/form-data"`, "sensitive health information"} {
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("owner page missing %s: %d %s", want, w.Code, w.Body)
		}
	}
	if strings.Contains(w.Body.String(), "https://canonical.example") {
		t.Error("owner page exposes a cross-origin URL")
	}
	for _, tc := range []struct {
		method, suffix string
		want           int
	}{
		{"PUT", "", 405}, {"GET", "/callback", 404}, {"POST", "/callback", 404},
	} {
		r := httptest.NewRequest(tc.method, "https://vpn.example"+ouraTestPath+tc.suffix, nil)
		r.SetBasicAuth("owner", "test-password")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.suffix, w.Code, tc.want)
		}
	}
	for _, header := range []string{"Origin", "Sec-Fetch-Site"} {
		r := ouraRequest(t, "synthetic.csv", []byte("a,b\n"), false, false)
		value := "https://different.example"
		if header == "Sec-Fetch-Site" {
			value = "cross-site"
		}
		r.Header.Set(header, value)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("cross-origin POST (%s) = %d, want 403", header, w.Code)
		}
	}
	h.ouraUploadMu.Lock()
	r = ouraRequest(t, "synthetic.csv", []byte("a,b\n"), false, false)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	h.ouraUploadMu.Unlock()
	if w.Code != http.StatusTooManyRequests || store.NumBlobs() != 0 {
		t.Errorf("busy upload = %d, %d stored blobs; want 429, 0", w.Code, store.NumBlobs())
	}
}

func TestOuraUploadRejectsInvalidInputsBeforeStorage(t *testing.T) {
	_, store, handler := ouraTestHost(t)
	zipFile := ouraZipFixture(t, []byte("a,b\n"))
	badHeaderZIP := bytes.Clone(zipFile)
	badHeaderZIP[0] = '!'
	tmpDir := t.TempDir()
	for _, env := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(env, tmpDir)
	}
	for _, tc := range []struct {
		name             string
		data             []byte
		extra, truncated bool
		want             int
	}{
		{"other.json", []byte("{}"), false, false, 415},
		{"text.zip", []byte("a,b\n"), false, false, 422},
		{"broken.zip", zipFile[:len(zipFile)-1], false, false, 422},
		{"bad-header.zip", badHeaderZIP, false, false, 422},
		{"binary.csv", zipFile, false, false, 422},
		{"empty.csv", []byte(" \r\n"), false, false, 422},
		{"extra.csv", []byte("a,b\n"), true, false, 400},
		{"incomplete.csv", []byte("a,b\n"), false, true, 400},
		{"too-big.csv", bytes.Repeat([]byte{'a'}, (ouraMaxCSVMiB<<20)+1), false, false, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, ouraRequest(t, tc.name, tc.data, tc.extra, tc.truncated))
			if w.Code != tc.want || strings.Contains(w.Body.String(), "Uploaded, not imported.") || store.NumBlobs() != 0 {
				t.Errorf("status %d, want %d, stored %d blobs: %s", w.Code, tc.want, store.NumBlobs(), w.Body)
			}
		})
	}
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Errorf("temporary directory was not empty after rejected uploads: %v, %v", entries, err)
	}
}

func TestOuraZIPPreview(t *testing.T) {
	_, _, handler := ouraTestHost(t)
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, data := range map[string]string{
		"App Data/dailysleep.csv":     "\ufeffid;contributors;day;score;timestamp\r\ns1;\"multi;\nline\";2026-01-01;75;synthetic\r\n",
		"App Data/dailyreadiness.csv": "id;day;wrong\nr1;2026-01-01;0\n",
		"App Data/dailyactivity.csv":  "id;day;score;steps;active_calories\na1;2026-01-01;90;2000;100\n",
		"App Data/heartrate_0.csv":    "timestamp;bpm;source;algorithm\nt1;70;fake;test\nt2;72;fake;test\n",
		"other/heartrate_0.csv":       "duplicate",
		"rawlocation.csv":             "do not show this",
	} {
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, ouraRequest(t, "synthetic.zip", b.Bytes(), false, false))
	body := w.Body.String()
	for _, want := range []string{"Uploaded, not imported.", "dailysleep.csv: 1 CSV data rows", "dailyactivity.csv: 1 CSV data rows", "dailyreadiness.csv: Expected columns not found.", "heartrate_0.csv: Multiple files with this name"} {
		if w.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("missing %q in response (%d): %s", want, w.Code, body)
		}
	}
	for _, unwanted := range []string{"rawlocation.csv", "2026-01-01", "multi;"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("preview leaked %q", unwanted)
		}
	}
}
