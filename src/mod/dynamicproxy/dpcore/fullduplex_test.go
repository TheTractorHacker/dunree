package dpcore_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/dpcore"
)

// A backend that answers (and flushes) the moment it has read the request body must
// not have its upstream connection torn down while the proxy is still finishing the
// upload. Without full duplex on the client side the HTTP/1 server closes the request
// body on the first response write, the transport sees that close fail and kills the
// connection mid-response, truncating the stream. The window is tiny, so repeat.
func TestPostBodyUploadDoesNotAbortFastStreamingResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("first"))
		w.(http.Flusher).Flush()
		w.Write([]byte("second"))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	proxy := dpcore.NewDynamicProxyCore(upstreamURL, "", &dpcore.DpcoreOptions{})
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := proxy.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{ProxyDomain: upstreamURL.Host, OriginalHost: r.Host}); err != nil {
			t.Errorf("proxy: %v", err)
			panic(http.ErrAbortHandler)
		}
	}))
	defer front.Close()

	for i := 0; i < 500; i++ {
		resp, err := http.Post(front.URL+"/up", "application/json", strings.NewReader(`{"a":1}`))
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != "firstsecond" {
			t.Fatalf("iteration %d: body %q err %v", i, body, err)
		}
	}
}
