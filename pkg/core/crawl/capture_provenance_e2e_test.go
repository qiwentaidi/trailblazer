package crawl

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCaptureNetworkActivityCollectsDOMStorageAndResponseProvenance(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<input id="prompt" value="hello"><script>
			localStorage.setItem('projectId','p-1');
			const input=document.querySelector('#prompt'); input.dispatchEvent(new Event('input',{bubbles:true}));
			fetch('/seed').then(r=>r.json()).then(x=>fetch('/api/items?id='+x.id,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({prompt:input.value,projectId:localStorage.getItem('projectId')})}));
			</script>`)
		case "/seed":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":"p-2"}`)
		case "/api/items":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	_, records, _, _ := CaptureNetworkActivityWithOptions(server.URL, CaptureOptions{Timeout: 15 * time.Second, InitialWait: 2 * time.Second, PostInteractionWait: 2 * time.Second, BrowserNoSandbox: true})
	var target *NetworkRecord
	for i := range records {
		if strings.Contains(records[i].URL, "/api/items") {
			target = &records[i]
			break
		}
	}
	if target == nil {
		t.Fatalf("target request not captured: %+v", records)
	}
	t.Logf("target body=%q url=%q provenance=%+v", target.RequestBody, target.URL, target.Provenance)
	if len(target.Provenance) < 1 {
		t.Fatalf("provenance = %+v, want response link", target.Provenance)
	}
	seen := map[ProvenanceSourceType]bool{}
	for _, p := range target.Provenance {
		seen[p.SourceType] = true
	}
	for _, want := range []ProvenanceSourceType{SourceDOMInput, SourceLocalStorage, SourcePreviousResponse} {
		if !seen[want] {
			t.Fatalf("sources = %+v, want %s", seen, want)
		}
	}
}

func TestCaptureNetworkActivityProvenanceHandlesConcurrentRequests(t *testing.T) {
	const page = `<!doctype html><html><body>
<input id="prompt" value="alpha">
<script>
localStorage.setItem("projectId", "beta");
document.querySelector("#prompt").dispatchEvent(new Event("input", {bubbles: true}));
Promise.all([
  fetch("/api/a?x=alpha").catch(function () {}),
  fetch("/api/b?y=beta").catch(function () {})
]);
</script>
</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, page)
	}))
	defer server.Close()

	_, records, _, _ := CaptureNetworkActivityWithOptions(server.URL+"/", CaptureOptions{
		BrowserNoSandbox:    true,
		InitialWait:         2 * time.Second,
		PostInteractionWait: 2 * time.Second,
		Timeout:             20 * time.Second,
	})
	targets := map[string]*NetworkRecord{}
	for i := range records {
		if strings.Contains(records[i].URL, "/api/a") || strings.Contains(records[i].URL, "/api/b") {
			targets[records[i].URL] = &records[i]
		}
	}
	if len(targets) == 0 {
		t.Skip("chromedp runtime unavailable in this environment")
	}

	for _, suffix := range []string{"/api/a?x=alpha", "/api/b?y=beta"} {
		var record *NetworkRecord
		for url, candidate := range targets {
			if strings.HasSuffix(url, suffix) {
				record = candidate
				break
			}
		}
		if record == nil {
			t.Fatalf("request %s not captured: %+v", suffix, records)
		}
		sources := map[ProvenanceSourceType]bool{}
		for _, provenance := range record.Provenance {
			sources[provenance.SourceType] = true
		}
		if !sources[SourceDOMInput] && !sources[SourceLocalStorage] {
			t.Fatalf("%s provenance = %+v, want dom-input or local-storage", suffix, record.Provenance)
		}
	}
}
