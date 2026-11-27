package crawl

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
)

// BrowserReplayResult is the bounded result of replaying a captured request
// inside a fresh browser page context. The page is used so cookies and other
// same-origin state can participate in the replay; sensitive response bodies
// are intentionally limited.
type BrowserReplayResult struct {
	StatusCode   int    `json:"status_code"`
	ResponseBody string `json:"response_body,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ReplayNetworkRecordInBrowser replays an authorized runtime record in a
// browser context. It navigates to the initiating page first, then performs
// fetch from that page so same-origin cookies and storage are available.
// Cookie/Host/Content-Length headers are deliberately omitted because the
// browser owns those values.
func ReplayNetworkRecordInBrowser(ctx context.Context, record NetworkRecord, timeout time.Duration) (BrowserReplayResult, error) {
	if strings.TrimSpace(record.URL) == "" || strings.TrimSpace(record.Method) == "" {
		return BrowserReplayResult{}, errors.New("crawl: replay requires URL and method")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, buildExecAllocatorOptions(CaptureOptions{})...)
	defer allocCancel()
	pageCtx, pageCancel := chromedp.NewContext(allocCtx)
	defer pageCancel()

	if err := chromedp.Run(pageCtx, emulation.SetUserAgentOverride(defaultCaptureUserAgent).
		WithAcceptLanguage(defaultCaptureLanguage).WithPlatform(defaultCapturePlatform), chromedp.Navigate(firstNonEmptyReplayPage(record.PageURL, record.URL))); err != nil {
		return BrowserReplayResult{}, err
	}

	headers := make(map[string]string, len(record.RequestHeaders))
	for name, value := range record.RequestHeaders {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "cookie" || lower == "host" || lower == "content-length" {
			continue
		}
		headers[name] = value
	}
	encodedHeaders, _ := json.Marshal(headers)
	encodedBody, _ := json.Marshal(record.RequestBody)
	encodedURL, _ := json.Marshal(record.URL)
	encodedMethod, _ := json.Marshal(strings.ToUpper(record.Method))
	var result struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	script := `(async()=>{try{const r=await fetch(` + string(encodedURL) + `,{method:` + string(encodedMethod) + `,headers:` + string(encodedHeaders) + `,body:` + string(encodedBody) + `,credentials:"include"});const t=await r.text();return {status:r.status,body:t.slice(0,131072)}}catch(e){return {status:0,body:String(e)}}})()`
	if err := chromedp.Run(pageCtx, chromedp.Evaluate(script, &result)); err != nil {
		return BrowserReplayResult{}, err
	}
	return BrowserReplayResult{StatusCode: result.Status, ResponseBody: result.Body}, nil
}

func firstNonEmptyReplayPage(pageURL, fallback string) string {
	if strings.TrimSpace(pageURL) != "" {
		return pageURL
	}
	return fallback
}
