package vuln

import (
	"net/http"
	"strings"
	"testing"
)

func TestBuildRawResponseIncludesStatusHeadersAndBody(t *testing.T) {
	headers := http.Header{
		"Content-Type":   {"application/json; charset=utf-8"},
		"X-Trace-Id":     {"trace-1"},
		"Content-Length": {"17"},
	}
	got := BuildRawResponse("HTTP/1.1", "200 OK", headers, []byte(`{"id":123,"ok":1}`))
	if !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("missing status line: %q", got)
	}
	if !strings.Contains(got, "Content-Type: application/json; charset=utf-8\r\n") {
		t.Fatalf("missing content type header: %q", got)
	}
	if !strings.Contains(got, "\r\n\r\n{\"id\":123,\"ok\":1}") {
		t.Fatalf("missing header/body separator or body: %q", got)
	}
	if body := RawResponseBody(got); body != `{"id":123,"ok":1}` {
		t.Fatalf("raw response body = %q", body)
	}
}

func TestBuildRawResponseFromRecordUsesCapturedStatusAndHeaders(t *testing.T) {
	body := `{"id":123,"name":"alice"}`
	got := BuildRawResponseFromRecord(http.StatusOK, map[string]string{
		"content-type": "application/json",
		"X-Request-Id": "request-1",
	}, body)
	if !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("missing status line: %q", got)
	}
	if !strings.Contains(got, "content-type: application/json\r\n") ||
		!strings.Contains(got, "X-Request-Id: request-1\r\n") {
		t.Fatalf("missing captured headers: %q", got)
	}
	if !strings.HasSuffix(got, "\r\n\r\n"+body) {
		t.Fatalf("missing captured body: %q", got)
	}
	if got := BuildRawResponseFromRecord(0, nil, body); got != body {
		t.Fatalf("unknown status must not fabricate a raw response, got %q", got)
	}
}

func TestRawResponseBodyKeepsBodyOnlyEvidence(t *testing.T) {
	body := `{"ok":true}`
	if RawResponseBody(body) != body {
		t.Fatalf("body-only evidence should be returned unchanged")
	}
	if !HasHTTPResponseStatusLine("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{}") {
		t.Fatal("LF separated raw response was not recognized")
	}
	if got := RawResponseBody("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{}"); got != "{}" {
		t.Fatalf("LF separated raw response body = %q", got)
	}
}
