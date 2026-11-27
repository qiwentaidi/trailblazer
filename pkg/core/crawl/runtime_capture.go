package crawl

import (
	"context"
	"net/url"
	"strings"

	"github.com/chromedp/chromedp"
)

const maxCapturedRuntimeCalls = 300

// runtimeBrowserCall 是浏览器侧 fetch/XHR/sendBeacon hook 记录的一次调用。
// 它补充 CDP Network 只提供 URL/method 的不足，保留调用方 JS 调用栈，
// 供后续接口与参数分析定位业务代码入口。
type runtimeBrowserCall struct {
	Via     string `json:"via"`
	Method  string `json:"method"`
	URL     string `json:"url"`
	Body    string `json:"body,omitempty"`
	Stack   string `json:"stack,omitempty"`
	PageURL string `json:"page_url,omitempty"`
	TS      int64  `json:"ts"`
}

// runtimeCallHookScript 在页面脚本执行前包装 fetch/XHR/sendBeacon。
// 只记录调用元数据和有界预览，不改变原调用行为，也不阻塞请求。
const runtimeCallHookScript = `(function () {
  if (window.__trailblazerRuntimeHookInstalled) {
    return;
  }
  window.__trailblazerRuntimeHookInstalled = true;

  var calls = [];
  var maxCalls = 300;
  var maxPreview = 2048;

  function preview(value) {
    if (value == null) {
      return "";
    }
    try {
      if (typeof value === "string") {
        return value.slice(0, maxPreview);
      }
      if (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams) {
        return value.toString().slice(0, maxPreview);
      }
      if (typeof FormData !== "undefined" && value instanceof FormData) {
        var form = {};
        value.forEach(function (itemValue, itemKey) {
          form[itemKey] = typeof itemValue === "string" ? itemValue : "[binary]";
        });
        return JSON.stringify(form).slice(0, maxPreview);
      }
      if (typeof value === "object") {
        return JSON.stringify(value).slice(0, maxPreview);
      }
    } catch (err) {}
    return String(value).slice(0, maxPreview);
  }

  function stackText() {
    try {
      var stack = new Error().stack || "";
      return stack.split("\n").slice(2, 8).join("\n").slice(0, maxPreview);
    } catch (err) {
      return "";
    }
  }

  function absoluteURL(value) {
    try {
      return new URL(String(value || ""), window.location.href).href;
    } catch (err) {
      return String(value || "");
    }
  }

  function record(via, method, rawURL, body) {
    if (!rawURL) {
      return;
    }
    try {
      if (calls.length >= maxCalls) {
        calls.shift();
      }
      calls.push({
        via: String(via || ""),
        method: String(method || "GET").toUpperCase(),
        url: absoluteURL(rawURL),
        body: preview(body),
        stack: stackText(),
        page_url: window.location.href,
        ts: Date.now()
      });
    } catch (err) {}
  }

  if (typeof window.fetch === "function") {
    var originalFetch = window.fetch;
    window.fetch = function (input, init) {
      try {
        var method = (init && init.method) || (input && input.method) || "GET";
        var target = typeof input === "string" ? input : ((input && input.url) || String(input));
        record("fetch", method, target, init && init.body);
      } catch (err) {}
      return originalFetch.apply(this, arguments);
    };
  }

  if (window.XMLHttpRequest && window.XMLHttpRequest.prototype) {
    var xhrProto = window.XMLHttpRequest.prototype;
    var originalOpen = xhrProto.open;
    var originalSend = xhrProto.send;
    if (typeof originalOpen === "function") {
      xhrProto.open = function (method, target) {
        try {
          this.__trailblazerMethod = method;
          this.__trailblazerURL = target;
        } catch (err) {}
        return originalOpen.apply(this, arguments);
      };
    }
    if (typeof originalSend === "function") {
      xhrProto.send = function (body) {
        try {
          record("xhr", this.__trailblazerMethod, this.__trailblazerURL, body);
        } catch (err) {}
        return originalSend.apply(this, arguments);
      };
    }
  }

  if (window.navigator && typeof window.navigator.sendBeacon === "function") {
    var originalBeacon = window.navigator.sendBeacon.bind(window.navigator);
    window.navigator.sendBeacon = function (target, body) {
      try {
        record("beacon", "POST", target, body);
      } catch (err) {}
      return originalBeacon(target, body);
    };
  }

  window.__trailblazerRuntimeCalls = calls;
})();`

const runtimeCallReadScript = `(function () {
  return (window.__trailblazerRuntimeCalls || []).slice(-300);
})()`

func readRuntimeBrowserCalls(ctx context.Context) ([]runtimeBrowserCall, error) {
	var calls []runtimeBrowserCall
	if err := chromedp.Evaluate(runtimeCallReadScript, &calls).Do(ctx); err != nil {
		return nil, err
	}
	if len(calls) > maxCapturedRuntimeCalls {
		calls = calls[len(calls)-maxCapturedRuntimeCalls:]
	}
	return calls, nil
}

// attachRuntimeCallStacks 按 method+URL 把浏览器侧调用栈回填到 CDP 记录。
// CDP 的 Initiator.Stack 需要 Debugger 域，且并非所有请求都有；这里的
// 页面侧 hook 是低成本的补充证据。
func attachRuntimeCallStacks(records []NetworkRecord, calls []runtimeBrowserCall) {
	if len(records) == 0 || len(calls) == 0 {
		return
	}
	byKey := make(map[string][]runtimeBrowserCall, len(calls))
	for _, call := range calls {
		key := runtimeCallKey(call.Method, call.URL)
		if key == "" {
			continue
		}
		byKey[key] = append(byKey[key], call)
	}
	cursor := make(map[string]int, len(byKey))
	for index := range records {
		record := &records[index]
		key := runtimeCallKey(record.Method, record.URL)
		if key == "" {
			continue
		}
		items := byKey[key]
		next := cursor[key]
		if next >= len(items) {
			continue
		}
		call := items[next]
		cursor[key] = next + 1
		if strings.TrimSpace(record.RequestBody) == "" && strings.TrimSpace(call.Body) != "" {
			record.RequestBody = limitCapturedBody(call.Body, maxCapturedRequestBodySize, "请求体过长，已截断")
		}
		stack := strings.TrimSpace(call.Stack)
		if stack == "" {
			continue
		}
		if via := strings.TrimSpace(call.Via); via != "" {
			stack = via + " <- " + stack
		}
		record.CallStack = limitCapturedBody(stack, 2048, "调用栈过长，已截断")
	}
}

func originOfURL(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func sameURLOrigin(rawURL, origin string) bool {
	if strings.TrimSpace(origin) == "" {
		return true
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if parsed.Scheme == "" && parsed.Host == "" {
		return true
	}
	return strings.EqualFold(parsed.Scheme+"://"+parsed.Host, origin)
}

func runtimeCallKey(method, rawURL string) string {
	normalizedMethod := strings.ToUpper(strings.TrimSpace(method))
	if normalizedMethod == "" {
		normalizedMethod = "GET"
	}
	normalizedURL := strings.TrimSpace(rawURL)
	if normalizedURL == "" {
		return ""
	}
	if parsed, err := url.Parse(normalizedURL); err == nil {
		parsed.Fragment = ""
		normalizedURL = parsed.String()
	}
	return normalizedMethod + "\x00" + normalizedURL
}
