package dpcore

import (
	"bytes"
	"io"
	"net/http/httptest"
	"runtime"
	"testing"
)

type discardResponse struct{ *httptest.ResponseRecorder }

func (discardResponse) Write(b []byte) (int, error) { return len(b), nil }

func BenchmarkCopySmallResponse(b *testing.B) {
	p := &ReverseProxy{}
	body := bytes.Repeat([]byte("a"), 1024)
	w := discardResponse{httptest.NewRecorder()}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := p.copyResponse(w, io.LimitReader(bytes.NewReader(body), 1024), 0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestCopyResponseReusesItsBuffer(t *testing.T) {
	p := &ReverseProxy{}
	w := discardResponse{httptest.NewRecorder()}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 200 {
		p.copyResponse(w, bytes.NewReader([]byte("hello")), 0)
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 2<<20 {
		t.Fatalf("200 small responses allocated %d bytes", used)
	}
}
