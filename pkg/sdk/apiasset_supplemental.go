package sdk

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/qiwentaidi/clients"
	"github.com/qiwentaidi/trailblazer/pkg/core/apicontext"
	"github.com/qiwentaidi/trailblazer/pkg/core/crawl"
	"golang.org/x/net/html"
	"golang.org/x/net/publicsuffix"
)

var supplementalLinkTargetPattern = regexp.MustCompile(`<([^>]+)>`)

var supplementalDocumentAttributes = map[string][]string{
	"a": {"href"}, "area": {"href"}, "link": {"href"},
	"iframe": {"src"}, "frame": {"src"},
	"script": {"src", "href"}, "form": {"action"},
	"button": {"formaction"}, "input": {"formaction"},
	"embed": {"src"}, "object": {"data", "codebase"},
	"blockquote": {"cite"}, "html": {"manifest"},
	"image": {"href"}, "use": {"href"},
}

type supplementalPage struct {
	url   string
	depth int
}

// crawlSupplementalAPIContexts follows in-scope document links and captures
// each page with the browser already used by Trailblazer.
func crawlSupplementalAPIContexts(target string, opts *APICrawlOptions, store *APIStore) ([]string, error) {
	base, err := url.Parse(target)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("apiasset: invalid crawl target %q", target)
	}
	pageTimeout := time.Duration(intOrDefault(opts.Timeout, 10)) * time.Second
	client := clients.NewRestyClient(nil, true).GetClient()
	client.Timeout = pageTimeout
	if opts.Proxy != "" {
		proxyURL, _ := url.Parse(opts.Proxy)
		if transport, ok := client.Transport.(*http.Transport); ok {
			copy := transport.Clone()
			copy.Proxy = http.ProxyURL(proxyURL)
			client.Transport = copy
		}
	}
	client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if !sameSupplementalScope(base, req.URL) {
			return http.ErrUseLastResponse
		}
		return nil
	}

	interval := time.Second / time.Duration(intOrDefault(opts.RateLimit, 150))
	if interval <= 0 {
		interval = time.Nanosecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	pages, scripts, depths, err := discoverSupplementalPages(base, opts, client, ticker.C)
	if err != nil {
		return pages, err
	}

	concurrency := intOrDefault(opts.Concurrency, 10)
	urls := make([]string, 0, len(pages)*4+len(scripts))
	urls = append(urls, scripts...)
	seenPages := make(map[string]struct{}, len(pages))
	pending := make([]supplementalPage, 0, len(pages))
	for _, page := range pages {
		seenPages[page] = struct{}{}
		pending = append(pending, supplementalPage{url: page, depth: depths[page]})
	}
	for len(pending) > 0 {
		jobs := make(chan supplementalPage)
		results := make(chan supplementalCaptureResult, len(pending))
		var wg sync.WaitGroup
		for range concurrency {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for page := range jobs {
					if apiAssetContext(opts).Err() != nil {
						return
					}
					var document, documentURL string
					networkURLs, records, _, _ := crawl.CaptureNetworkActivityWithOptions(page.url, crawl.CaptureOptions{
						Context: apiAssetContext(opts), Timeout: pageTimeout,
						BrowserNoSandbox: opts.BrowserNoSandbox,
						InitialWait:      time.Second, PostInteractionWait: time.Second,
						ProxyServer: opts.Proxy, Headers: opts.Headers,
						AutoExploreRoutes: true, MaxExploreRoutes: 10, MaxRouteClicks: 10,
						OnDocument: func(pageURL, value string) { documentURL, document = pageURL, value },
					})
					result := supplementalCaptureResult{page: page, urls: networkURLs}
					if document != "" {
						if root, err := html.Parse(strings.NewReader(document)); err == nil {
							pageURL, _ := url.Parse(documentURL)
							result.links, result.scripts = supplementalDocumentLinks(root, pageURL, base)
						}
					}
					for _, record := range records {
						ctx := apicontext.Build(apicontext.Observation{
							Method: record.Method, URL: record.URL, PostData: record.RequestBody,
							ReqHeaders: record.RequestHeaders, RespStatus: record.ResponseCode,
							RespHeaders: record.ResponseHeaders, RespBody: []byte(record.ResponseBody),
							ResourceType: record.ResourceType, PageURL: record.PageURL,
						})
						if ctx != nil && (opts.OnAPIContext == nil || opts.OnAPIContext(ctx)) {
							store.Add(ctx)
						}
					}
					results <- result
				}
			}()
		}
	feed:
		for _, page := range pending {
			select {
			case <-apiAssetContext(opts).Done():
				break feed
			case <-ticker.C:
			}
			select {
			case jobs <- page:
			case <-apiAssetContext(opts).Done():
				break feed
			}
		}
		close(jobs)
		wg.Wait()
		close(results)
		batch := pending
		pending = nil
		byURL := make(map[string]supplementalCaptureResult, len(batch))
		for result := range results {
			byURL[result.page.url] = result
		}
		for _, page := range batch {
			result, ok := byURL[page.url]
			if !ok {
				continue
			}
			urls = append(urls, result.page.url)
			urls = append(urls, result.urls...)
			urls = append(urls, result.scripts...)
			if result.page.depth >= intOrDefault(opts.MaxDepth, 3) {
				continue
			}
			for _, link := range result.links {
				if _, exists := seenPages[link]; exists || (opts.MaxPages > 0 && len(seenPages) >= opts.MaxPages) {
					continue
				}
				seenPages[link] = struct{}{}
				pending = append(pending, supplementalPage{url: link, depth: result.page.depth + 1})
			}
		}
		if err := apiAssetContext(opts).Err(); err != nil {
			return urls, err
		}
	}
	sort.Strings(urls)
	return urls, apiAssetContext(opts).Err()
}

type supplementalCaptureResult struct {
	page    supplementalPage
	urls    []string
	links   []string
	scripts []string
}

// discoverSupplementalPages follows document links without a hidden page cap.
// MaxDepth and the optional MaxPages bound the crawl when the caller needs it.
func discoverSupplementalPages(base *url.URL, opts *APICrawlOptions, client *http.Client, ticks <-chan time.Time) ([]string, []string, map[string]int, error) {
	root := *base
	root.Fragment = ""
	queue := []supplementalPage{{url: root.String()}}
	seen := map[string]struct{}{root.String(): {}}
	pages := make([]string, 0, 32)
	scripts := make([]string, 0, 16)
	depths := make(map[string]int)
	seenScripts := make(map[string]struct{})
	for head := 0; head < len(queue) && (opts.MaxPages <= 0 || len(pages) < opts.MaxPages); head++ {
		if err := apiAssetContext(opts).Err(); err != nil {
			return pages, scripts, depths, err
		}
		page := queue[head]
		pages = append(pages, page.url)
		depths[page.url] = page.depth
		if page.depth >= intOrDefault(opts.MaxDepth, 3) {
			continue
		}
		select {
		case <-apiAssetContext(opts).Done():
			return pages, scripts, depths, apiAssetContext(opts).Err()
		case <-ticks:
		}
		req, err := http.NewRequestWithContext(apiAssetContext(opts), http.MethodGet, page.url, nil)
		if err != nil {
			continue
		}
		for name, value := range opts.Headers {
			req.Header.Set(name, value)
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || !supplementalHTMLResponse(resp) {
			resp.Body.Close()
			continue
		}
		pageURL := resp.Request.URL
		links, headerScripts := supplementalHeaderLinks(resp.Header, pageURL, base)
		rootNode, parseErr := html.Parse(io.LimitReader(resp.Body, 2*1024*1024))
		resp.Body.Close()
		if parseErr != nil {
			continue
		}
		pageLinks, scriptLinks := supplementalDocumentLinks(rootNode, pageURL, base)
		links = append(links, pageLinks...)
		for _, script := range append(headerScripts, scriptLinks...) {
			if _, ok := seenScripts[script]; !ok {
				seenScripts[script] = struct{}{}
				scripts = append(scripts, script)
			}
		}
		for _, link := range links {
			if _, ok := seen[link]; ok {
				continue
			}
			seen[link] = struct{}{}
			queue = append(queue, supplementalPage{url: link, depth: page.depth + 1})
		}
	}
	return pages, scripts, depths, apiAssetContext(opts).Err()
}

func supplementalHTMLResponse(resp *http.Response) bool {
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	return contentType == "" || strings.Contains(contentType, "text/html") || strings.Contains(contentType, "application/xhtml+xml")
}

func supplementalHeaderLinks(headers http.Header, page, base *url.URL) ([]string, []string) {
	pages := make([]string, 0, 4)
	scripts := make([]string, 0, 2)
	appendLink := func(raw string) {
		if link := supplementalPageURL(raw, page, base); link != "" {
			pages = append(pages, link)
		} else if link := supplementalScriptURL(raw, page, base); link != "" {
			scripts = append(scripts, link)
		}
	}
	for _, header := range []string{"Content-Location", "Refresh"} {
		for _, value := range headers.Values(header) {
			if header == "Refresh" {
				value = supplementalRefreshTarget(value)
			}
			appendLink(value)
		}
	}
	for _, value := range headers.Values("Link") {
		for _, match := range supplementalLinkTargetPattern.FindAllStringSubmatch(value, -1) {
			appendLink(match[1])
		}
	}
	return pages, scripts
}

func supplementalRefreshTarget(value string) string {
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if len(part) >= 4 && strings.EqualFold(part[:4], "url=") {
			return strings.Trim(strings.TrimSpace(part[4:]), `"'`)
		}
	}
	return ""
}

func supplementalDocumentLinks(root *html.Node, page, base *url.URL) ([]string, []string) {
	pages := make([]string, 0, 16)
	scripts := make([]string, 0, 8)
	seenPages := make(map[string]struct{})
	seenScripts := make(map[string]struct{})
	resolvePage := page
	baseFound := false
	var findBase func(*html.Node)
	findBase = func(node *html.Node) {
		if baseFound {
			return
		}
		if node.Type == html.ElementNode && node.Data == "base" {
			for _, item := range node.Attr {
				if item.Key == "href" {
					if ref, err := url.Parse(strings.TrimSpace(item.Val)); err == nil {
						candidate := page.ResolveReference(ref)
						if sameSupplementalScope(base, candidate) {
							resolvePage = candidate
							baseFound = true
						}
					}
					return
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findBase(child)
		}
	}
	findBase(root)
	appendLink := func(raw string) {
		if link := supplementalPageURL(raw, resolvePage, base); link != "" {
			if _, exists := seenPages[link]; !exists {
				seenPages[link] = struct{}{}
				pages = append(pages, link)
			}
			return
		}
		if link := supplementalScriptURL(raw, resolvePage, base); link != "" {
			if _, exists := seenScripts[link]; !exists {
				seenScripts[link] = struct{}{}
				scripts = append(scripts, link)
			}
		}
	}
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode {
			allowed := supplementalDocumentAttributes[node.Data]
			if node.Data == "form" || node.Data == "button" || node.Data == "input" {
				for _, item := range node.Attr {
					if (item.Key == "method" || item.Key == "formmethod") &&
						!strings.EqualFold(strings.TrimSpace(item.Val), "get") && strings.TrimSpace(item.Val) != "" {
						allowed = nil
					}
				}
			}
			for _, item := range node.Attr {
				for _, attr := range allowed {
					if item.Key == attr {
						appendLink(item.Val)
					}
				}
				if item.Key == "hx-get" {
					appendLink(item.Val)
				}
			}
			if node.Data == "meta" {
				refresh := false
				content := ""
				for _, item := range node.Attr {
					if item.Key == "http-equiv" && strings.EqualFold(item.Val, "refresh") {
						refresh = true
					}
					if item.Key == "content" {
						content = item.Val
					}
				}
				if refresh {
					appendLink(supplementalRefreshTarget(content))
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	return pages, scripts
}

func supplementalPageURL(raw string, page, base *url.URL) string {
	candidate := supplementalResolveURL(raw, page, base)
	if candidate == nil || !supplementalDocumentPath(candidate.Path) {
		return ""
	}
	return candidate.String()
}

func supplementalScriptURL(raw string, page, base *url.URL) string {
	candidate := supplementalResolveURL(raw, page, base)
	if candidate == nil || !strings.HasSuffix(strings.ToLower(candidate.Path), ".js") {
		return ""
	}
	return candidate.String()
}

func supplementalResolveURL(raw string, page, base *url.URL) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" || page == nil {
		return nil
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	candidate := page.ResolveReference(ref)
	candidate.Fragment = ""
	if !sameSupplementalScope(base, candidate) {
		return nil
	}
	return candidate
}

func sameSupplementalScope(base, candidate *url.URL) bool {
	if base == nil || candidate == nil ||
		(candidate.Scheme != "http" && candidate.Scheme != "https") ||
		base.Hostname() == "" || candidate.Hostname() == "" {
		return false
	}
	baseHost := strings.ToLower(base.Hostname())
	candidateHost := strings.ToLower(candidate.Hostname())
	if baseHost == candidateHost {
		return true
	}
	if net.ParseIP(baseHost) != nil {
		return false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(baseHost)
	if err != nil {
		if strings.Contains(baseHost, ".") {
			return false
		}
		domain = baseHost
	}
	return candidateHost == domain || strings.HasSuffix(candidateHost, "."+domain)
}

func supplementalDocumentPath(path string) bool {
	last := path[strings.LastIndex(path, "/")+1:]
	if !strings.Contains(last, ".") {
		return true
	}
	ext := strings.ToLower(last[strings.LastIndex(last, "."):])
	switch ext {
	case ".js", ".css", ".json", ".xml", ".txt", ".map", ".pdf",
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
		".woff", ".woff2", ".ttf", ".eot", ".zip", ".gz":
		return false
	default:
		return true
	}
}
