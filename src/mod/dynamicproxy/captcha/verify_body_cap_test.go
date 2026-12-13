package captcha

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func multipartBody(t *testing.T, fileBytes int, asFile bool) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if asFile {
		fw, _ := mw.CreateFormFile("upload", "x.bin")
		fw.Write(bytes.Repeat([]byte("A"), fileBytes))
	} else {
		mw.WriteField("junk", strings.Repeat("A", fileBytes))
	}
	mw.Close()
	return &buf, mw.FormDataContentType()
}

func TestHandleVerificationHugeMultipartRejectedWithoutTempFiles(t *testing.T) {
	for _, asFile := range []bool{true, false} {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		body, ct := multipartBody(t, 8<<20, asFile)
		r := httptest.NewRequest(http.MethodPost, "https://app.example.com"+VerifyPath, body)
		r.Header.Set("Content-Type", ct)
		w := httptest.NewRecorder()
		err := HandleVerification(w, r, &Config{}, NewSessionStoreWithSecret("s"), "203.0.113.9")
		if err == nil || w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("asFile=%v: want 413 and an error, got %d %v", asFile, w.Code, err)
		}
		entries, _ := os.ReadDir(tmp)
		if len(entries) != 0 {
			t.Fatalf("asFile=%v: %d temp files left behind", asFile, len(entries))
		}
	}
}

func TestHandleVerificationHugeUrlencodedRejected(t *testing.T) {
	body := "cf-turnstile-response=" + strings.Repeat("a", 1<<20)
	r := httptest.NewRequest(http.MethodPost, "https://app.example.com"+VerifyPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if err := HandleVerification(w, r, &Config{}, NewSessionStoreWithSecret("s"), "203.0.113.9"); err == nil || w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("want 413, got %d %v", w.Code, err)
	}
}

func TestHandleVerificationSmallFileUploadRefused(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	body, ct := multipartBody(t, 100, true)
	r := httptest.NewRequest(http.MethodPost, "https://app.example.com"+VerifyPath, body)
	r.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	if err := HandleVerification(w, r, &Config{}, NewSessionStoreWithSecret("s"), "203.0.113.9"); err == nil || w.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d %v", w.Code, err)
	}
}
