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
