package crawl

import (
	"regexp"
	"strings"
)

const (
	maxRequestBlueprintLiteralScanBytes = 4 * 1024 * 1024
	maxRequestBlueprintLiteralPaths     = 128
	maxRequestBlueprintLiteralSnippet   = 160
)

var jsStringLiteralPattern = regexp.MustCompile("[\"'`]([^\"'`\\s]{3,200})[\"'`]")
var jsLiteralMethodAfterPattern = regexp.MustCompile(`(?i)^\s*,\s*[^;{}]{0,120}?\bmethod\s*:\s*["'](GET|POST|PUT|DELETE|PATCH)["']`)
var jsLiteralCallBeforePattern = regexp.MustCompile(`(?i)\.(get|post|put|delete|patch)\s*\(\s*$`)
var jsLiteralConcatCallBeforePattern = regexp.MustCompile(`(?i)\.(get|post|put|delete|patch)\s*\([^;{}]{0,120}\+\s*$`)

var jsAPIPathPrefixes = []string{
	"/api/", "/rest/", "/graphql", "/gateway/", "/gapi/",
	"/v1/", "/v2/", "/v3/", "/v4/",
}

var jsStaticAssetSuffixes = []string{
	".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
	".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".pdf",
}

// extractRequestBlueprintsFromStringLiterals recovers API-looking paths from
// minified bundles that are too large for full anchor slicing. These are
// deliberately low-confidence candidates: method comes from nearby method
// literals when possible, otherwise GET.
func extractRequestBlueprintsFromStringLiterals(fileURL, content string) []RequestBlueprint {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil
	}
	if len(content) > maxRequestBlueprintLiteralScanBytes {
		content = content[:maxRequestBlueprintLiteralScanBytes]
	}
	matches := jsStringLiteralPattern.FindAllStringSubmatchIndex(content, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	blueprints := make([]RequestBlueprint, 0, 32)
	for _, match := range matches {
		if len(match) < 4 || len(blueprints) >= maxRequestBlueprintLiteralPaths {
			break
		}
		valueStart, valueEnd := match[2], match[3]
		path := jsAPIPathFromLiteral(content[valueStart:valueEnd])
		if path == "" {
			continue
		}
		method := inferRequestBlueprintLiteralMethod(content, match[0], match[1])
		key := method + "\x00" + path
		if seen[key] {
			continue
		}
		seen[key] = true
		snippet := requestBlueprintLiteralSnippet(content, match[0], match[1])
		blueprint := RequestBlueprint{
			Path:                  path,
			Method:                method,
			Client:                "js-api-string",
			Context:               []string{"method-inferred:" + method, "string-literal-api-path"},
			Source:                RequestBlueprintSource{File: fileURL, Snippet: snippet, StartOffset: match[0], EndOffset: match[1]},
			Confidence:            "low",
			ConfidenceReason:      "API path was found as a string literal without full request construction context",
			ExtractionSource:      "js-static-string-literal",
			AnalysisStage:         "string-literal",
			CompatibleAPIRequests: 1,
		}
		blueprint.ID = buildRequestBlueprintID(blueprint)
		blueprints = append(blueprints, blueprint)
	}
	return blueprints
}

func jsAPIPathFromLiteral(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" || strings.ContainsAny(value, "${} \t\r\n\\") || strings.Contains(value, "://") {
		return ""
	}
	if !strings.HasPrefix(value, "/") {
		return ""
	}
	if index := strings.IndexAny(value, "?#"); index >= 0 {
		value = value[:index]
	}
	value = strings.TrimSpace(value)
	if value == "" || value == "/" || len(value) > 180 {
		return ""
	}
	lower := strings.ToLower(value)
	matchedPrefix := false
	for _, prefix := range jsAPIPathPrefixes {
		if strings.HasPrefix(lower, prefix) {
			matchedPrefix = true
			break
		}
	}
	if !matchedPrefix {
		return ""
	}
	if strings.HasSuffix(lower, "/") && (lower == "/api/" || lower == "/rest/" || lower == "/graphql" || lower == "/gateway/") {
		return ""
	}
	for _, suffix := range jsStaticAssetSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return ""
		}
	}
	if strings.Contains(lower, "swagger") || strings.Contains(lower, "/redoc") || strings.Contains(lower, "/docs/") {
		return ""
	}
	return value
}

func inferRequestBlueprintLiteralMethod(content string, start, end int) string {
	// Only direct call syntax (axios.post("/api/x", ...)) is strong enough to
	// infer the method; otherwise a nearby unrelated .post( would mislabel GETs.
	prefixStart := start - 80
	if prefixStart < 0 {
		prefixStart = 0
	}
	prefix := content[prefixStart:start]
	if match := jsLiteralCallBeforePattern.FindStringSubmatch(prefix); len(match) > 1 {
		return strings.ToUpper(match[1])
	}
	concatStart := start - 160
	if concatStart < 0 {
		concatStart = 0
	}
	if match := jsLiteralConcatCallBeforePattern.FindStringSubmatch(content[concatStart:start]); len(match) > 1 {
		return strings.ToUpper(match[1])
	}
	// Object literals commonly put method after url: {url: "/api/x", method: "POST"}.
	suffixEnd := end + 160
	if suffixEnd > len(content) {
		suffixEnd = len(content)
	}
	if match := jsLiteralMethodAfterPattern.FindStringSubmatch(content[end:suffixEnd]); len(match) > 1 {
		return strings.ToUpper(match[1])
	}
	return "GET"
}

func requestBlueprintLiteralSnippet(content string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(content) {
		end = len(content)
	}
	if end-start > maxRequestBlueprintLiteralSnippet {
		end = start + maxRequestBlueprintLiteralSnippet
	}
	return strings.TrimSpace(content[start:end])
}

func mergeLiteralRequestBlueprints(existing []RequestBlueprint, literals []RequestBlueprint) []RequestBlueprint {
	if len(literals) == 0 {
		return existing
	}
	known := make(map[string]bool, len(existing))
	for _, blueprint := range existing {
		known[strings.ToUpper(strings.TrimSpace(blueprint.Method))+"\x00"+strings.TrimSpace(blueprint.Path)] = true
	}
	for _, blueprint := range literals {
		key := strings.ToUpper(strings.TrimSpace(blueprint.Method)) + "\x00" + strings.TrimSpace(blueprint.Path)
		if known[key] {
			continue
		}
		known[key] = true
		existing = append(existing, blueprint)
	}
	return existing
}
