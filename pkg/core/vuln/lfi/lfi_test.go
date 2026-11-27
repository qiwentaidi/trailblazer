package lfi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/qiwentaidi/trailblazer/pkg/config"
	"github.com/qiwentaidi/trailblazer/pkg/core/structs"
)

const testLFIPayload = "../../../etc/passwd"

func TestInjectLFIPayloadWithValidURL(t *testing.T) {
	original := structs.APIRequest{
		URL:    "http://example.com/api/download?file=report.pdf",
		Method: http.MethodGet,
	}

	got := injectLFIPayload(original, testLFIPayload, nil)

	if got.Params.Get("file") != testLFIPayload {
		t.Fatalf("payload not injected into URL query param: %+v", got.Params)
	}
	if got.URL != "http://example.com/api/download" {
		t.Fatalf("query should move out of URL, got %q", got.URL)
	}
	if original.Params != nil || original.URL != "http://example.com/api/download?file=report.pdf" {
		t.Fatalf("injectLFIPayload mutated caller request: %+v", original)
	}
}

func TestInjectLFIPayloadHandlesMalformedURL(t *testing.T) {
	t.Run("invalid escape in path is repaired", func(t *testing.T) {
		original := structs.APIRequest{
			URL:    "http://example.com/api/%zz?file=from-query",
			Params: url.Values{"path": {"original"}},
		}

		got := injectLFIPayload(original, testLFIPayload, nil)

		if got.Params.Get("file") != testLFIPayload || got.Params.Get("path") != testLFIPayload {
			t.Fatalf("payload not injected for malformed URL: %+v", got.Params)
		}
		if _, err := url.Parse(got.URL); err != nil {
			t.Fatalf("repaired URL is still unparseable: %q: %v", got.URL, err)
		}
		if strings.Contains(got.URL, "%zz") {
			t.Fatalf("invalid escape was not escaped: %q", got.URL)
		}
		if original.Params.Get("path") != "original" {
			t.Fatalf("injectLFIPayload mutated caller params: %+v", original.Params)
		}
	})

	t.Run("unrepairable URL still injects explicit params", func(t *testing.T) {
		original := structs.APIRequest{
			URL:    "http://example.com:invalid/api?file=from-query",
			Params: url.Values{"path": {"original"}},
		}

		got := injectLFIPayload(original, testLFIPayload, nil)

		if got.Params.Get("file") != testLFIPayload || got.Params.Get("path") != testLFIPayload {
			t.Fatalf("payload not injected when URL cannot be parsed: %+v", got.Params)
		}
		if strings.Contains(got.URL, "?") {
			t.Fatalf("query string should be folded into params, got %q", got.URL)
		}
	})
}

func TestInjectLFIPayloadSkipsUnrelatedParams(t *testing.T) {
	original := structs.APIRequest{
		URL:    "http://example.com/api/%zz",
		Params: url.Values{"q": {"1"}},
	}

	got := injectLFIPayload(original, testLFIPayload, nil)

	if got.Params.Get("q") != "1" {
		t.Fatalf("unrelated param was modified: %+v", got.Params)
	}
	if _, exists := got.Params["file"]; exists {
		t.Fatalf("payload injected without a matching keyword: %+v", got.Params)
	}
}

func TestLocalFileInclusionProbesMalformedURL(t *testing.T) {
	requestPayloads := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := r.URL.Query().Get("file")
		select {
		case requestPayloads <- payload:
		default:
		}
		if payload == testLFIPayload {
			_, _ = io.WriteString(w, "root:x:0:0:root:/root:/bin/bash")
			return
		}
		_, _ = io.WriteString(w, "not found")
	}))
	defer srv.Close()

	// "/api/%zz" 不是合法 URL。修复前 injectLFIPayload 会在 url.Parse
	// 返回 nil 后解引用并 panic；修复后仍应完成 LFI 探测。
	result, err := TestLocalFileInclusion(structs.APIRequest{
		URL:    srv.URL + "/api/%zz",
		Method: http.MethodGet,
		Params: url.Values{"file": {"report.pdf"}},
	}, config.LFIConfig{
		Enabled:       true,
		Payloads:      []string{testLFIPayload},
		MatchKeywords: []string{"root:x:"},
	})
	if err != nil {
		t.Fatalf("TestLocalFileInclusion returned error: %v", err)
	}
	if result == nil || !result.Vulnerable {
		t.Fatalf("malformed URL should still be probed, got %+v", result)
	}
	select {
	case got := <-requestPayloads:
		if got != testLFIPayload {
			t.Fatalf("server received payload %q, want %q", got, testLFIPayload)
		}
	default:
		t.Fatal("no LFI probe request reached the server")
	}
}
