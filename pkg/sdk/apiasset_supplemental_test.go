package sdk

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qiwentaidi/trailblazer/pkg/core/apicontext"
	"golang.org/x/net/html"
)

func TestSupplementalDocumentLinksStayInScope(t *testing.T) {
	root, err := html.Parse(strings.NewReader(`<a href="/child">child</a><a href="https://elsewhere.test/page">other</a><a href="/bundle.js">script</a>`))
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse("https://example.test/")
	links, scripts := supplementalDocumentLinks(root, base, base)
	if len(links) != 1 || links[0] != "https://example.test/child" {
		t.Fatalf("document links = %v", links)
	}
	if len(scripts) != 1 || scripts[0] != "https://example.test/bundle.js" {
		t.Fatalf("script links = %v", scripts)
	}
}

func TestSupplementalScopeMatchesRegisteredDomain(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/")
	for raw, want := range map[string]bool{
		"https://app.example.com:8443/page": true,
		"http://api.example.com/page":       true,
		"https://example.com/page":          true,
		"https://notexample.com/page":       false,
		"https://example.com.evil/page":     false,
		"mailto:user@example.com":           false,
	} {
		candidate, _ := url.Parse(raw)
		if got := sameSupplementalScope(base, candidate); got != want {
			t.Errorf("scope(%q) = %v, want %v", raw, got, want)
		}
	}
	local, _ := url.Parse("http://localhost:8080/")
	child, _ := url.Parse("http://app.localhost:9090/")
	if !sameSupplementalScope(local, child) {
		t.Fatal("localhost subdomain should remain in scope")
	}
}

func TestSupplementalDocumentLinksFindsAdditionalPages(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/docs/start")
	markup := `<base href="/docs/">
		<a href="next.php">next</a><area href="map">
		<iframe src="https://api.example.com/view"></iframe>
		<link href="more.html"><script src="bundle.js"></script>
		<object data="embed.html"></object>
		<form action="search"><button formaction="other"></button></form>
		<form method="post" action="submit"></form>
		<div hx-get="partial"></div>
		<meta http-equiv="refresh" content="0; url=/moved">
		<a href="https://notexample.com/out">outside</a>`
	root, err := html.Parse(strings.NewReader(markup))
	if err != nil {
		t.Fatal(err)
	}
	pages, scripts := supplementalDocumentLinks(root, base, base)
	for _, want := range []string{
		"https://app.example.com/docs/next.php", "https://app.example.com/docs/map",
		"https://api.example.com/view",
		"https://app.example.com/docs/more.html", "https://app.example.com/docs/search",
		"https://app.example.com/docs/embed.html",
		"https://app.example.com/docs/other", "https://app.example.com/docs/partial",
		"https://app.example.com/moved",
	} {
		if !slices.Contains(pages, want) {
			t.Errorf("missing page %q from %v", want, pages)
		}
	}
	if slices.Contains(pages, "https://app.example.com/docs/submit") || len(pages) != 9 {
		t.Fatalf("unexpected pages: %v", pages)
	}
	if len(scripts) != 1 || scripts[0] != "https://app.example.com/docs/bundle.js" {
		t.Fatalf("scripts = %v", scripts)
	}
}

func TestSupplementalDocumentLinksFindsFramesetPage(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/")
	root, err := html.Parse(strings.NewReader(`<html><frameset><frame src="/legacy.jsp"></frameset></html>`))
	if err != nil {
		t.Fatal(err)
	}
	pages, _ := supplementalDocumentLinks(root, base, base)
	if len(pages) != 1 || pages[0] != "https://app.example.com/legacy.jsp" {
		t.Fatalf("frameset pages = %v", pages)
	}
}

func TestSupplementalHeaderLinks(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/")
	headers := http.Header{
		"Content-Location": []string{"/content"},
		"Refresh":          []string{"0; URL='https://api.example.com/moved'"},
		"Link":             []string{`</next>; rel="next", </preload.js>; rel="preload", <https://outside.test/page>; rel="next"`},
	}
	links, scripts := supplementalHeaderLinks(headers, base, base)
	for _, want := range []string{"https://app.example.com/content", "https://api.example.com/moved", "https://app.example.com/next"} {
		if !slices.Contains(links, want) {
			t.Errorf("missing header link %q from %v", want, links)
		}
	}
	if len(links) != 3 {
		t.Fatalf("unexpected header links: %v", links)
	}
	if len(scripts) != 1 || scripts[0] != "https://app.example.com/preload.js" {
		t.Fatalf("header scripts = %v", scripts)
	}
}

func TestDiscoverSupplementalPagesBeyondOldLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			for i := range 70 {
				_, _ = fmt.Fprintf(w, `<a href="/page/%d">page</a>`, i)
			}
		} else if r.URL.Path == "/page/0" {
			_, _ = w.Write([]byte(`<script src="/child-bundle.js"></script>`))
		}
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	ticker := time.NewTicker(time.Microsecond)
	defer ticker.Stop()
	pages, scripts, _, err := discoverSupplementalPages(base, &APICrawlOptions{MaxDepth: 2}, server.Client(), ticker.C)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 71 || !slices.Contains(scripts, server.URL+"/child-bundle.js") {
		t.Fatalf("pages=%d scripts=%v", len(pages), scripts)
	}
	limited, _, _, err := discoverSupplementalPages(base, &APICrawlOptions{MaxDepth: 2, MaxPages: 10}, server.Client(), ticker.C)
	if err != nil || len(limited) != 10 {
		t.Fatalf("limited pages=%d err=%v", len(limited), err)
	}
}

func TestSupplementalCrawlerCapturesLinkedPageAPI(t *testing.T) {
	if !supplementalBrowserAvailable() {
		t.Skip("Chrome is not installed")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a href="/child">child</a>`))
		case "/child":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<script>fetch('/api/child')</script>`))
		case "/api/child":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store := apicontext.NewStore()
	urls, err := crawlSupplementalAPIContexts(server.URL, &APICrawlOptions{
		MaxDepth: 1, Timeout: 10, Concurrency: 1, RateLimit: 100,
		BrowserNoSandbox: true,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) == 0 {
		t.Fatal("supplemental crawler returned no URLs")
	}
	for _, item := range store.List() {
		if item.Method == "GET" && item.PathTemplate == "/api/child" {
			return
		}
	}
	t.Fatalf("linked page API not captured: %+v", store.List())
}

func TestSupplementalCrawlerFollowsRenderedDOMLinks(t *testing.T) {
	if !supplementalBrowserAvailable() {
		t.Skip("Chrome is not installed")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<body><script>document.body.insertAdjacentHTML('beforeend','<a style="display:none" href="/dynamic">dynamic</a>')</script></body>`))
		case "/dynamic":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<script>fetch('/api/rendered')</script>`))
		case "/api/rendered":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	store := apicontext.NewStore()
	urls, err := crawlSupplementalAPIContexts(server.URL, &APICrawlOptions{
		MaxDepth: 1, Timeout: 12, Concurrency: 1, RateLimit: 100,
		BrowserNoSandbox: true,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(urls, server.URL+"/dynamic") {
		t.Fatalf("rendered page not crawled: %v", urls)
	}
	for _, item := range store.List() {
		if item.Method == "GET" && item.PathTemplate == "/api/rendered" {
			return
		}
	}
	t.Fatalf("rendered page API not captured: %+v", store.List())
}

func supplementalBrowserAvailable() bool {
	if os.Getenv("CHROME_BIN") != "" {
		return true
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if _, err := exec.LookPath(name); err == nil {
			return true
		}
	}
	_, err := os.Stat("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
	return err == nil
}
