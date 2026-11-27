package crawl

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

// discoveredSpaRoute 是浏览器脚本上报的前端路由原始结构。
type discoveredSpaRoute struct {
	Path           string `json:"path"`
	Name           string `json:"name"`
	SourceKind     string `json:"source_kind"`
	Source         string `json:"source"`
	PageURL        string `json:"page_url"`
	DiscoveredAtMS int64  `json:"discovered_at_ms"`
}

// spaRouteDiscoveryScript 在页面脚本执行前安装路由观察器：
//   - history.pushState/replaceState 与 popstate/hashchange 产生的前端跳转；
//   - 当前 DOM 中同源、非静态资源、非危险动作的 a[href]。
//
// 它只观察 SPA 的“页面路由”，不把 /api 请求或静态资源当成待浏览页面。
const spaRouteDiscoveryScriptTemplate = `(function () {
  if (window.__trailblazerSpaRouteHookInstalled) {
    return;
  }
  window.__trailblazerSpaRouteHookInstalled = true;

  var routes = [];
  var seen = {};
  var maxRoutes = 200;
  var targetOrigin = __TRAILBLAZER_TARGET_ORIGIN__;
  var assetPattern = /\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|otf|eot|mp4|mp3|webm|pdf|zip|gz|apk|exe|md|txt|xml|csv|json|ya?ml|log|rss|atom)$/i;
  var dangerousPathPattern = /(?:^|[/?#&._-])(?:logout|signout|sign-out|log-out|delete|remove|destroy|revoke|unsubscribe|disable)(?:[/?#&._-]|$)/i;
  var dangerousTextPattern = /(?:logout|sign out|log out|delete|remove|destroy|revoke|unsubscribe|退出|注销|删除|移除|清空|禁用)/i;

  function addRoute(rawValue, name, sourceKind, source) {
    if (routes.length >= maxRoutes) {
      return;
    }
    var parsed;
    try {
      parsed = new URL(String(rawValue || ""), window.location.href);
    } catch (err) {
      return;
    }
    if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) {
      return;
    }
    if (parsed.origin !== (targetOrigin || window.location.origin)) {
      return;
    }
    if (assetPattern.test(parsed.pathname || "")) {
      return;
    }
    if (/https?%3a%2f%2f|https?:\/\//i.test(parsed.search || "")) {
      return;
    }
    if (dangerousPathPattern.test((parsed.pathname || "") + (parsed.hash || ""))) {
      return;
    }
    var href = parsed.href;
    if (!href || seen[href]) {
      return;
    }
    seen[href] = true;
    routes.push({
      path: href,
      name: String(name || "").replace(/\s+/g, " ").trim(),
      source_kind: String(sourceKind || ""),
      source: String(source || ""),
      page_url: window.location.href,
      discovered_at_ms: Date.now()
    });
  }

  function addCurrentRoute(sourceKind, source) {
    addRoute(window.location.href, "", sourceKind, source);
  }

  function isSameOriginURL(value) {
    try {
      var parsed = new URL(String(value || ""), window.location.href);
      return parsed.origin === (targetOrigin || window.location.origin);
    } catch (err) {
      return false;
    }
  }

  // 扫描器只应在目标域内导航；对 window.open 和带 href 的任意元素做兜底，
  // 避免业务按钮/菜单把浏览器带到外部站点后污染采集结果。
  if (typeof window.open === "function") {
    var originalOpen = window.open;
    window.open = function (url) {
      if (url && !isSameOriginURL(url)) {
        return null;
      }
      return originalOpen.apply(window, arguments);
    };
  }

  document.addEventListener("click", function (event) {
    var node = event.target;
    var holder = node && node.closest ? node.closest("[href]") : null;
    if (!holder) {
      return;
    }
    var href = String(holder.getAttribute("href") || holder.href || "").trim();
    if (!href || href === "#" || /^javascript:/i.test(href)) {
      return;
    }
    var blocked = false;
    try {
      var parsed = new URL(href, window.location.href);
      blocked = !isSameOriginURL(parsed.href) || /https?%3a%2f%2f|https?:\/\//i.test(parsed.search || "");
    } catch (err) {
      blocked = true;
    }
    if (blocked) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);

  var historySourceKinds = {pushState: "history-push", replaceState: "history-replace"};
  ["pushState", "replaceState"].forEach(function (methodName) {
    var original = window.history && window.history[methodName];
    if (typeof original !== "function") {
      return;
    }
    try {
      window.history[methodName] = function () {
        var result = original.apply(this, arguments);
        addCurrentRoute(historySourceKinds[methodName] || "history-" + methodName, "history." + methodName);
        return result;
      };
    } catch (err) {}
  });

  window.addEventListener("popstate", function () {
    addCurrentRoute("popstate", "popstate");
  }, true);
  window.addEventListener("hashchange", function () {
    addCurrentRoute("hashchange", "hashchange");
  }, true);

  function routePathFromRecord(record, parentPath) {
    var routePath = "";
    if (typeof record === "string") {
      routePath = record;
    } else if (record && typeof record.path === "string") {
      routePath = record.path;
    } else if (record && typeof record.fullPath === "string") {
      routePath = record.fullPath;
    } else if (record && typeof record.to === "string") {
      routePath = record.to;
    }
    routePath = String(routePath || "").trim();
    if (!routePath || routePath === "*") {
      return "";
    }
    if (routePath.charAt(0) !== "/") {
      if (!parentPath || parentPath === "/") {
        routePath = "/" + routePath.replace(/^\/+/, "");
      } else {
        routePath = parentPath.replace(/\/+$/, "") + "/" + routePath.replace(/^\/+/, "");
      }
    }
    return routePath.replace(/\/{2,}/g, "/");
  }

  function addRouteTree(records, sourceKind, source, parentPath, depth) {
    if (!records || typeof records.length !== "number" || depth > 6) {
      return;
    }
    var limit = Math.min(records.length, 256);
    for (var index = 0; index < limit && routes.length < maxRoutes; index++) {
      var record = records[index];
      var routePath = routePathFromRecord(record, parentPath);
      if (routePath) {
        var routeName = record && typeof record.name === "string" ? record.name : "";
        addRoute(routePath, routeName, sourceKind, source + "[" + index + "]");
      }
      if (record && Array.isArray(record.children)) {
        addRouteTree(record.children, sourceKind, source + "[" + index + "].children", routePath || parentPath, depth + 1);
      }
    }
  }

  function addRouterRoutes(router, source) {
    if (!router || typeof router !== "object") {
      return;
    }
    try {
      if (typeof router.getRoutes === "function") {
        addRouteTree(router.getRoutes(), "router-get-routes", source + ".getRoutes()", "", 0);
      }
    } catch (err) {}
    try {
      if (router.options && Array.isArray(router.options.routes)) {
        addRouteTree(router.options.routes, "router-options", source + ".options.routes", "", 0);
      }
    } catch (err) {}
    try {
      if (router.matcher && typeof router.matcher.getRoutes === "function") {
        addRouteTree(router.matcher.getRoutes(), "router-matcher", source + ".matcher.getRoutes()", "", 0);
      }
    } catch (err) {}
  }

  function looksLikeReactRouteRecord(route) {
    if (!route || typeof route !== "object") {
      return false;
    }
    if (typeof route.path === "string") {
      return true;
    }
    if (route.index === true) {
      return true;
    }
    if (typeof route.id === "string" && Array.isArray(route.children)) {
      return true;
    }
    if (typeof route.name === "string" && (Array.isArray(route.childRoutes) || Array.isArray(route.routes))) {
      return true;
    }
    return false;
  }

  function reactRouteName(route) {
    if (!route || typeof route !== "object") {
      return "";
    }
    if (typeof route.name === "string") {
      return route.name;
    }
    if (typeof route.id === "string") {
      return route.id;
    }
    return "";
  }

  function joinReactRoutePath(parentPath, route) {
    if (!route || typeof route !== "object") {
      return "";
    }
    if (route.index === true) {
      return parentPath || "/";
    }
    var rawPath = "";
    if (typeof route.path === "string") {
      rawPath = route.path;
    } else if (typeof route.to === "string") {
      rawPath = route.to;
    } else if (typeof route.from === "string") {
      rawPath = route.from;
    }
    if (!rawPath) {
      return "";
    }
    return routePathFromRecord(rawPath, parentPath);
  }

  function readReactRoutes(routes, sourceKind, source, parentPath, depth) {
    if (!Array.isArray(routes) || depth > 8) {
      return;
    }
    var limit = Math.min(routes.length, 256);
    for (var index = 0; index < limit && routes.length < maxRoutes; index++) {
      var route = routes[index];
      if (!looksLikeReactRouteRecord(route)) {
        continue;
      }
      var fullPath = joinReactRoutePath(parentPath, route);
      if (fullPath && fullPath !== "*") {
        addRoute(fullPath, reactRouteName(route), sourceKind, source + "[" + index + "]");
      }
      var nextBase = fullPath || parentPath;
      var childKeys = ["children", "childRoutes", "routes"];
      for (var keyIndex = 0; keyIndex < childKeys.length; keyIndex++) {
        var children = route[childKeys[keyIndex]];
        if (Array.isArray(children)) {
          readReactRoutes(children, sourceKind, source + "[" + index + "]." + childKeys[keyIndex], nextBase, depth + 1);
        }
      }
    }
  }

  function readReactJSXRoutes(value, sourceKind, source, parentPath, depth) {
    if (depth > 8 || value == null) {
      return;
    }
    if (Array.isArray(value)) {
      var limit = Math.min(value.length, 256);
      for (var index = 0; index < limit && routes.length < maxRoutes; index++) {
        readReactJSXRoutes(value[index], sourceKind, source + "[" + index + "]", parentPath, depth + 1);
      }
      return;
    }
    if (typeof value !== "object") {
      return;
    }
    var props = value.props;
    if (!props || typeof props !== "object") {
      return;
    }
    var nextBase = parentPath;
    if (typeof props.path === "string") {
      nextBase = routePathFromRecord(props.path, parentPath);
      if (nextBase && nextBase !== "*") {
        addRoute(nextBase, "", sourceKind, source + ".props.path");
      }
    } else if (props.index === true) {
      nextBase = parentPath || "/";
      addRoute(nextBase, "", sourceKind, source + ".props.index");
    } else if (typeof props.to === "string" && /^\/|^#\//.test(props.to)) {
      nextBase = routePathFromRecord(props.to, parentPath);
      if (nextBase && nextBase !== "*") {
        addRoute(nextBase, "", sourceKind, source + ".props.to");
      }
    }
    if (props.children != null) {
      readReactJSXRoutes(props.children, sourceKind, source + ".props.children", nextBase, depth + 1);
    }
  }

  function reactFiberTagName(tag) {
    switch (tag) {
      case 0: return "FunctionComponent";
      case 1: return "ClassComponent";
      case 3: return "HostRoot";
      case 5: return "HostComponent";
      case 10: return "ContextProvider";
      case 11: return "ForwardRef";
      case 14: return "MemoComponent";
      case 15: return "SimpleMemoComponent";
      default: return "fiber";
    }
  }

  function getReactFiberProp(node) {
    if (!node || typeof node !== "object") {
      return "";
    }
    try {
      var keys = Object.getOwnPropertyNames(node);
      for (var index = 0; index < keys.length; index++) {
        if (keys[index].indexOf("__reactFiber$") === 0 || keys[index].indexOf("__reactInternalInstance$") === 0) {
          return keys[index];
        }
      }
    } catch (err) {}
    return "";
  }

  function findReactHostFibers() {
    if (!document || !document.body) {
      return [];
    }
    var roots = [];
    var queue = [document.body];
    var head = 0;
    var steps = 0;
    var visited = new Set();
    var seenFibers = new Set();
    while (head < queue.length && steps < 4096) {
      var node = queue[head++];
      steps++;
      if (!node || visited.has(node)) {
        continue;
      }
      visited.add(node);
      if (node.nodeType === 1) {
        var fiberProp = getReactFiberProp(node);
        if (fiberProp && node[fiberProp] && typeof node[fiberProp] === "object" && !seenFibers.has(node[fiberProp])) {
          seenFibers.add(node[fiberProp]);
          roots.push(node[fiberProp]);
        }
      }
      var children = node.childNodes || [];
      for (var index = 0; index < children.length && queue.length < 8192; index++) {
        queue.push(children[index]);
      }
    }
    return roots;
  }

  function findReactFiberRoot(fiber) {
    if (!fiber || typeof fiber !== "object") {
      return null;
    }
    var current = fiber;
    var depth = 0;
    while (current && depth < 10000) {
      if (current.tag === 3) {
        if (current.stateNode && current.stateNode.current && current.stateNode.current.child) {
          return current.stateNode.current.child;
        }
        return current.child || current;
      }
      current = current.return;
      depth++;
    }
    return fiber;
  }

  function inspectReactFiberRoutes(startFiber, source) {
    if (!startFiber || typeof startFiber !== "object") {
      return;
    }
    var stack = [startFiber];
    var seen = new Set();
    var steps = 0;
    while (stack.length && steps < 4096) {
      var fiber = stack.pop();
      steps++;
      if (!fiber || typeof fiber !== "object" || seen.has(fiber)) {
        continue;
      }
      seen.add(fiber);
      try {
        var props = fiber.memoizedProps || fiber.pendingProps || null;
        var fiberSource = source + "." + reactFiberTagName(fiber.tag);
        if (props && typeof props === "object") {
          if (props.router && props.router.routes && Array.isArray(props.router.routes)) {
            readReactRoutes(props.router.routes, "react-router-provider", fiberSource + ".props.router.routes", "", 0);
          }
          if (Array.isArray(props.routes)) {
            readReactRoutes(props.routes, "react-routes-props", fiberSource + ".props.routes", "", 0);
          }
          if (props.children != null) {
            readReactJSXRoutes(props.children, "react-jsx-routes", fiberSource + ".props.children", "", 0);
          }
        }
      } catch (err) {}
      if (fiber.child) {
        stack.push(fiber.child);
      }
      if (fiber.sibling) {
        stack.push(fiber.sibling);
      }
    }
  }

  function scanReactRouters() {
    var hostFibers = findReactHostFibers();
    for (var index = 0; index < hostFibers.length; index++) {
      inspectReactFiberRoutes(findReactFiberRoot(hostFibers[index]), "react-root[" + index + "]");
    }
  }

  function scanRouters() {
    var candidates = [];
    function push(router, source) {
      if (router && typeof router === "object") {
        candidates.push({router: router, source: source});
      }
    }
    push(window.__VUE_ROUTER__, "window.__VUE_ROUTER__");
    push(window.__vue_router__, "window.__vue_router__");
    push(window.router, "window.router");
    var roots = ["#app", "#root", "[data-v-app]"];
    for (var rootIndex = 0; rootIndex < roots.length; rootIndex++) {
      try {
        var nodes = document.querySelectorAll(roots[rootIndex]);
        for (var nodeIndex = 0; nodeIndex < nodes.length; nodeIndex++) {
          var node = nodes[nodeIndex];
          if (node.__vue_app__ && node.__vue_app__.config && node.__vue_app__.config.globalProperties) {
            push(node.__vue_app__.config.globalProperties.$router, roots[rootIndex] + ".__vue_app__.$router");
          }
          if (node.__vue__ && node.__vue__.$router) {
            push(node.__vue__.$router, roots[rootIndex] + ".__vue__.$router");
          }
        }
      } catch (err) {}
    }
    for (var index = 0; index < candidates.length && routes.length < maxRoutes; index++) {
      addRouterRoutes(candidates[index].router, candidates[index].source);
    }
    if (routes.length < maxRoutes) {
      scanReactRouters();
    }
  }

  function scanAnchors() {
    addCurrentRoute("location-current", "location.href");
    scanRouters();
    try {
      var anchors = document.querySelectorAll("a[href]");
      for (var index = 0; index < anchors.length && routes.length < maxRoutes; index++) {
        var anchor = anchors[index];
        if (!anchor || anchor.hasAttribute("download")) {
          continue;
        }
        if (String(anchor.getAttribute("target") || "").toLowerCase() === "_blank") {
          continue;
        }
        var text = String(anchor.textContent || "").replace(/\s+/g, " ").trim();
        if (dangerousTextPattern.test(text)) {
          continue;
        }
        addRoute(anchor.href, text, "dom-anchor", "a[href]");
      }
    } catch (err) {}
  }

  window.__trailblazerSpaScanAnchors = scanAnchors;
  window.__trailblazerSpaRoutes = routes;
  scanAnchors();
})();`

func buildSpaRouteDiscoveryScript(targetURL string) string {
	origin := ""
	if parsed, err := url.Parse(strings.TrimSpace(targetURL)); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		origin = parsed.Scheme + "://" + parsed.Host
	}
	return strings.ReplaceAll(
		spaRouteDiscoveryScriptTemplate,
		"__TRAILBLAZER_TARGET_ORIGIN__",
		strconv.Quote(origin),
	)
}

// spaRouteReadScript 读取时重新扫描一次 DOM，避免依赖页面渲染完成时机。
const spaRouteReadScript = `(function () {
  try {
    if (typeof window.__trailblazerSpaScanAnchors === "function") {
      window.__trailblazerSpaScanAnchors();
    }
  } catch (err) {}
  return (window.__trailblazerSpaRoutes || []).slice(-200);
})()`

// collectPageEvidenceAction 把路由/运行时证据读取包成 chromedp action。
func collectPageEvidenceAction(collect func(context.Context)) chromedp.Action {
	return chromedp.ActionFunc(func(ctx context.Context) error {
		if collect != nil {
			collect(ctx)
		}
		return nil
	})
}

// readSpaDiscoveredRoutes 读取当前页面累计发现的 SPA 路由。
func readSpaDiscoveredRoutes(ctx context.Context) ([]FrontendRouteRecord, error) {
	var raw []discoveredSpaRoute
	if err := chromedp.Evaluate(spaRouteReadScript, &raw).Do(ctx); err != nil {
		return nil, err
	}
	records := make([]FrontendRouteRecord, 0, len(raw))
	for _, item := range raw {
		routePath := strings.TrimSpace(item.Path)
		if routePath == "" {
			continue
		}
		discoveredAt := time.Now()
		if item.DiscoveredAtMS > 0 {
			discoveredAt = time.UnixMilli(item.DiscoveredAtMS)
		}
		records = append(records, FrontendRouteRecord{
			Path:         routePath,
			Name:         strings.TrimSpace(item.Name),
			SourceKind:   strings.TrimSpace(item.SourceKind),
			Source:       strings.TrimSpace(item.Source),
			PageURL:      strings.TrimSpace(item.PageURL),
			DiscoveredAt: discoveredAt,
		})
	}
	return records, nil
}
