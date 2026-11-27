package crawl

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSpaRouteDiscoveryScriptInstallsHistoryAndAnchorHooks(t *testing.T) {
	script := buildSpaRouteDiscoveryScript("https://example.test/app")
	if !strings.Contains(script, `"https://example.test"`) {
		t.Fatalf("target origin should be embedded, got %q", script)
	}
	if strings.Contains(script, "__TRAILBLAZER_TARGET_ORIGIN__") {
		t.Fatal("target origin placeholder was not substituted")
	}
	required := []string{
		`window.__trailblazerSpaRoutes`,
		`window.__trailblazerSpaScanAnchors`,
		`["pushState", "replaceState"]`,
		`"popstate"`,
		`"hashchange"`,
		`document.querySelectorAll("a[href]")`,
		`"dom-anchor"`,
		`dangerousPathPattern`,
		`location-current`,
		`router-get-routes`,
		`window.__VUE_ROUTER__`,
		`react-router-provider`,
		`react-routes-props`,
		`__reactFiber$`,
		`window.open`,
	}
	for _, snippet := range required {
		if !strings.Contains(script, snippet) {
			t.Fatalf("SPA discovery script should contain %q", snippet)
		}
	}
}

func TestRuntimeCallHookScriptWrapsFetchXHRAndBeacon(t *testing.T) {
	required := []string{
		`window.__trailblazerRuntimeCalls`,
		`originalFetch`,
		`XMLHttpRequest.prototype`,
		`sendBeacon`,
		`new Error().stack`,
	}
	for _, snippet := range required {
		if !strings.Contains(runtimeCallHookScript, snippet) {
			t.Fatalf("runtime hook script should contain %q", snippet)
		}
	}
}

func TestAttachRuntimeCallStacksMatchesMethodAndURL(t *testing.T) {
	records := []NetworkRecord{
		{Method: "POST", URL: "https://example.test/api/items#frag"},
		{Method: "GET", URL: "https://example.test/api/items"},
		{Method: "DELETE", URL: "https://example.test/api/items"},
	}
	calls := []runtimeBrowserCall{
		{Via: "fetch", Method: "post", URL: "https://example.test/api/items", Body: `{"name":"demo"}`, Stack: "at submit (app.js:1:2)"},
		{Via: "xhr", Method: "GET", URL: "https://example.test/api/items", Stack: "at load (app.js:3:4)"},
	}

	attachRuntimeCallStacks(records, calls)

	if !strings.Contains(records[0].CallStack, "fetch") || !strings.Contains(records[0].CallStack, "submit") {
		t.Fatalf("POST record should get fetch stack, got %q", records[0].CallStack)
	}
	if records[0].RequestBody != `{"name":"demo"}` {
		t.Fatalf("POST record body should be backfilled, got %q", records[0].RequestBody)
	}
	if !strings.Contains(records[1].CallStack, "xhr") || !strings.Contains(records[1].CallStack, "load") {
		t.Fatalf("GET record should get xhr stack, got %q", records[1].CallStack)
	}
	if records[2].CallStack != "" {
		t.Fatalf("DELETE record has no matching runtime call, got %q", records[2].CallStack)
	}
}

const spaRouteCaptureTestPage = `<!doctype html>
<html>
  <body>
    <a id="reports-link" href="/reports">Reports</a>
    <a id="external-link" href="__EXTERNAL__/out">External</a>
    <a id="redirect-link" href="/redirect?to=__EXTERNAL__/out">Redirect</a>
    <div id="div-external" class="ant-btn" role="button" tabindex="0" href="__EXTERNAL__/div" onclick="window.location.href=this.getAttribute('href')">External Div</div>
    <script>
      (function () {
        function call(path) {
          fetch(path, {headers: {"X-Trailblazer-Test": "1"}}).catch(function () {});
        }
        if (location.pathname === "/") {
          setTimeout(function () {
            history.pushState({}, "", "/dashboard");
            call("/api/dashboard");
          }, 200);
        }
        if (location.pathname === "/dashboard") {
          call("/api/dashboard");
        }
        if (location.pathname === "/reports") {
          call("/api/reports");
        }
      })();
    </script>
  </body>
</html>`

func TestCaptureNetworkActivityExploresSpaRoutes(t *testing.T) {
	var mu sync.Mutex
	apiHits := map[string]int{}
	var externalHits int
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		externalHits++
		mu.Unlock()
		_, _ = w.Write([]byte("external"))
	}))
	defer external.Close()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			mu.Lock()
			apiHits[r.URL.Path]++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, strings.ReplaceAll(spaRouteCaptureTestPage, "__EXTERNAL__", external.URL))
	}))
	defer server.Close()

	_, records, _, routes := CaptureNetworkActivityWithOptions(server.URL+"/", CaptureOptions{
		BrowserNoSandbox:     true,
		AutoExploreRoutes:    true,
		MaxExploreRoutes:     3,
		MaxRouteClicks:       1,
		RouteInteractionWait: 700 * time.Millisecond,
		InitialWait:          1200 * time.Millisecond,
		PostInteractionWait:  2000 * time.Millisecond,
		Timeout:              25 * time.Second,
	})

	if len(records) == 0 && len(routes) == 0 {
		t.Skip("chromedp runtime unavailable in this environment")
	}

	routePaths := make(map[string]bool, len(routes))
	for _, route := range routes {
		routePaths[route.Path] = true
	}
	for _, suffix := range []string{"/dashboard", "/reports"} {
		found := false
		for routePath := range routePaths {
			if strings.HasSuffix(strings.TrimRight(routePath, "/"), suffix) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected discovered route %s, got %+v", suffix, routes)
		}
	}

	mu.Lock()
	dashboardHits := apiHits["/api/dashboard"]
	reportsHits := apiHits["/api/reports"]
	extHits := externalHits
	mu.Unlock()
	if dashboardHits == 0 || reportsHits == 0 {
		t.Fatalf("expected route exploration to call both APIs, hits=%+v", apiHits)
	}
	if extHits != 0 {
		t.Fatalf("external redirect was followed %d time(s); route exploration must stay on target origin", extHits)
	}
	for routePath := range routePaths {
		if strings.Contains(routePath, external.URL) || strings.Contains(routePath, "/redirect") {
			t.Fatalf("external/redirect URL must not be discovered as a route: %q", routePath)
		}
	}
	for _, record := range records {
		if strings.Contains(record.URL, external.URL) {
			t.Fatalf("external request should not be captured: %q", record.URL)
		}
	}

	var stackFound bool
	for _, record := range records {
		if strings.Contains(record.URL, "/api/dashboard") && record.CallStack != "" {
			stackFound = true
			break
		}
	}
	if !stackFound {
		t.Fatalf("expected runtime call stack on /api/dashboard record, got %+v", records)
	}
}

func TestCaptureNetworkActivityDiscoversVueRouterTable(t *testing.T) {
	const page = `<!doctype html><html><body><div id="app"></div><script>
window.__VUE_ROUTER__ = { getRoutes: function () { return [
  {path: "/settings", name: "settings", children: [{path: "preferences", name: "preferences"}]},
  {path: "/orders/:id", name: "order"}
]; } };
</script></body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, page)
	}))
	defer server.Close()

	_, _, _, routes := CaptureNetworkActivityWithOptions(server.URL+"/", CaptureOptions{
		BrowserNoSandbox:    true,
		InitialWait:         time.Second,
		PostInteractionWait: time.Second,
		Timeout:             15 * time.Second,
	})
	if len(routes) == 0 {
		t.Skip("chromedp runtime unavailable in this environment")
	}
	byPath := make(map[string]bool, len(routes))
	for _, route := range routes {
		byPath[route.Path] = true
	}
	for _, suffix := range []string{"/settings", "/settings/preferences", "/orders/:id"} {
		found := false
		for routePath := range byPath {
			if strings.HasSuffix(strings.TrimRight(routePath, "/"), suffix) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected router route %s, got %+v", suffix, routes)
		}
	}
}

func TestCaptureNetworkActivityDiscoversReactFiberRouterTable(t *testing.T) {
	const page = `<!doctype html><html><body><div id="app"></div><script>
(function () {
  var leaf = {
    tag: 0,
    memoizedProps: {router: {routes: [
      {path: "/react-reports", children: [{path: "react-hidden"}]},
      {path: "/react-orders/:id"}
    ]}},
    child: null,
    sibling: null,
    return: null
  };
  var root = {tag: 3, stateNode: {current: {child: leaf}}, child: leaf, return: null};
  leaf.return = root;
  document.getElementById("app")["__reactFiber$trailblazer"] = leaf;
})();
</script></body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, page)
	}))
	defer server.Close()

	_, _, _, routes := CaptureNetworkActivityWithOptions(server.URL+"/", CaptureOptions{
		BrowserNoSandbox:    true,
		InitialWait:         time.Second,
		PostInteractionWait: time.Second,
		Timeout:             15 * time.Second,
	})
	if len(routes) == 0 {
		t.Skip("chromedp runtime unavailable in this environment")
	}
	byPath := make(map[string]bool, len(routes))
	for _, route := range routes {
		byPath[route.Path] = true
	}
	for _, suffix := range []string{"/react-reports", "/react-reports/react-hidden", "/react-orders/:id"} {
		found := false
		for routePath := range byPath {
			if strings.HasSuffix(strings.TrimRight(routePath, "/"), suffix) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected React fiber route %s, got %+v", suffix, routes)
		}
	}
}

func TestSameOriginAsEntryRejectsExternalRoutes(t *testing.T) {
	cases := []struct {
		entry     string
		candidate string
		want      bool
	}{
		{"http://127.0.0.1:3001/", "http://127.0.0.1:3001/#/search", true},
		{"http://127.0.0.1:3001/", "http://127.0.0.1:3002/#/search", false},
		{"https://example.test/app", "https://example.test/other", true},
		{"https://example.test/app", "https://external.test/other", false},
		{"https://example.test/app", "/relative", false},
	}
	for _, tc := range cases {
		if got := sameOriginAsEntry(tc.entry, tc.candidate); got != tc.want {
			t.Fatalf("sameOriginAsEntry(%q, %q) = %v, want %v", tc.entry, tc.candidate, got, tc.want)
		}
	}
}

func TestRouteExplorationLimitFitsRemainingBudget(t *testing.T) {
	cases := []struct {
		name       string
		remaining  time.Duration
		maxRoutes  int
		wait       time.Duration
		postWait   time.Duration
		wantRoutes int
	}{
		{"plenty of time", 30 * time.Second, 8, 2 * time.Second, 6 * time.Second, 6},
		{"too little time", 5 * time.Second, 8, 2 * time.Second, 0, 0},
		{"max routes wins", 20 * time.Second, 3, 2 * time.Second, 0, 3},
		{"short wait", 10 * time.Second, 8, time.Second, 500 * time.Millisecond, 3},
		{"no budget", time.Minute, 0, time.Second, time.Second, 0},
		{"expired", 0, 8, time.Second, time.Second, 0},
	}
	for _, tc := range cases {
		if got := routeExplorationLimit(tc.remaining, tc.maxRoutes, tc.wait, tc.postWait); got != tc.wantRoutes {
			t.Fatalf("%s: routeExplorationLimit() = %d, want %d", tc.name, got, tc.wantRoutes)
		}
	}
}

func TestCaptureNetworkActivityBlocksTopLevelLocationNavigation(t *testing.T) {
	var externalHits atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits.Add(1)
		_, _ = w.Write([]byte("external"))
	}))
	defer external.Close()

	var targetHits atomic.Int32
	const page = `<!doctype html><html><body><script>
if (!sessionStorage.getItem("trailblazer-blocked-once")) {
  sessionStorage.setItem("trailblazer-blocked-once", "1");
  setTimeout(function () { location.href = "__EXTERNAL__/out"; }, 300);
}
</script></body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, strings.ReplaceAll(page, "__EXTERNAL__", external.URL))
	}))
	defer server.Close()

	_, records, _, _ := CaptureNetworkActivityWithOptions(server.URL+"/", CaptureOptions{
		BrowserNoSandbox:    true,
		InitialWait:         1500 * time.Millisecond,
		PostInteractionWait: time.Second,
		Timeout:             15 * time.Second,
	})
	if targetHits.Load() == 0 {
		t.Skip("chromedp runtime unavailable in this environment")
	}
	if got := externalHits.Load(); got != 0 {
		t.Fatalf("top-level location.href escaped to external origin %d time(s)", got)
	}
	if got := targetHits.Load(); got < 2 {
		t.Fatalf("expected target page to be reloaded after blocked navigation, hits=%d", got)
	}
	for _, record := range records {
		if strings.Contains(record.URL, external.URL) {
			t.Fatalf("external request should not be captured: %q", record.URL)
		}
	}
}
