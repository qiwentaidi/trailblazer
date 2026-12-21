package lfi

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/qiwentaidi/trailblazer/pkg/config"
	"github.com/qiwentaidi/trailblazer/pkg/core/structs"
	"github.com/qiwentaidi/trailblazer/pkg/core/vuln"
)

// defaultLFIParamKeywords 是未配置参数关键词时使用的默认词表。
var defaultLFIParamKeywords = []string{"file", "path", "filepath"}

// LFIResult 表示 LFI 测试结果
type LFIResult struct {
	Vulnerable bool   `json:"vulnerable"`
	Payload    string `json:"payload"`
	Response   string `json:"response"`
	Reason     string `json:"reason"`
}

// TestLocalFileInclusion 测试任意文件读取漏洞
// apiReq: 原始 API 请求
// cfg: LFI配置（包含payloads、参数关键词、匹配关键词）
// returns: LFIResult 测试结果
func TestLocalFileInclusion(apiReq structs.APIRequest, cfg config.LFIConfig) (*LFIResult, error) {
	// 如果未启用，直接返回
	if !cfg.Enabled {
		return &LFIResult{
			Vulnerable: false,
			Reason:     "LFI检测未启用",
		}, nil
	}

	// 检查是否有相关参数，如果没有则跳过测试
	hasRelevantParam := false
	paramKeywords := cfg.ParamKeywords
	if len(paramKeywords) == 0 {
		paramKeywords = defaultLFIParamKeywords
	}

	if apiReq.Params != nil {
		for paramName := range apiReq.Params {
			paramNameLower := strings.ToLower(paramName)
			for _, kw := range paramKeywords {
				if strings.Contains(paramNameLower, strings.ToLower(kw)) {
					hasRelevantParam = true
					break
				}
			}
			if hasRelevantParam {
				break
			}
		}
	}

	// 如果没有相关参数，直接返回不进行测试
	if !hasRelevantParam {
		return &LFIResult{
			Vulnerable: false,
			Payload:    "",
			Response:   "",
			Reason:     "接口无相关参数，跳过LFI检测",
		}, nil
	}

	// 优先使用规则配置
	if len(cfg.Rules) > 0 {
		for _, rule := range cfg.Rules {
			for _, payload := range rule.Payloads {
				modifiedReq := injectLFIPayload(apiReq, payload, paramKeywords)
				resp, err := vuln.SendAPIRequest(modifiedReq, true)
				if err != nil {
					continue
				}

				body := string(resp.Body())
				rawResponse := vuln.BuildRawResponseFromResty(resp, resp.Body())

				// 根据规则类型进行匹配
				matched := false
				switch rule.MatchType {
				case "regex":
					matched = isLFIMatchedByRegex(body, rule.Regex)
				case "word":
					matched = isLFIMatchedByWords(body, rule.Words, rule.Condition)
				}

				if matched {
					return &LFIResult{
						Vulnerable: true,
						Payload:    payload,
						Response:   rawResponse,
						Reason:     "检测到任意文件读取漏洞",
					}, nil
				}
			}
		}
	} else {
		// 兼容旧配置：使用 payloads 和 matchKeywords
		payloads := cfg.Payloads
		if len(payloads) == 0 {
			payloads = []string{
				"../../../etc/passwd",
				"..\\..\\..\\windows\\win.ini",
				"/etc/passwd",
			}
		}

		for _, payload := range payloads {
			modifiedReq := injectLFIPayload(apiReq, payload, paramKeywords)
			resp, err := vuln.SendAPIRequest(modifiedReq, true)
			if err != nil {
				continue
			}

			body := string(resp.Body())
			rawResponse := vuln.BuildRawResponseFromResty(resp, resp.Body())

			if isLFIResponse(body, cfg.MatchKeywords) {
				return &LFIResult{
					Vulnerable: true,
					Payload:    payload,
					Response:   rawResponse,
					Reason:     "检测到任意文件读取漏洞",
				}, nil
			}

			if containsFileSystemError(body) {
				return &LFIResult{
					Vulnerable: true,
					Payload:    payload,
					Response:   rawResponse,
					Reason:     "检测到文件系统访问错误，可能存在路径遍历",
				}, nil
			}
		}
	}

	return &LFIResult{
		Vulnerable: false,
		Payload:    "",
		Response:   "",
		Reason:     "未检测到任意文件读取漏洞",
	}, nil
}

// injectLFIPayload 将载荷注入到 API 请求中（使用配置的参数关键词）。
//
// 目标 URL 来自外部采集，可能包含 net/url 拒绝的字符（例如路径中的裸 "%"
// 或控制字符）。这里既不能忽略 url.Parse 的错误直接解引用返回的 *url.URL，
// 也不能因为解析失败就跳过注入：先对可修复的字符做最小转义；完全无法解析
// 时仍拆出查询串并保留调用方已传入的参数，让畸形 URL 目标继续进入探测流程。
func injectLFIPayload(apiReq structs.APIRequest, payload string, paramKeywords []string) structs.APIRequest {
	modifiedReq := apiReq
	// 深拷贝，避免注入时改写调用方共享的 Params。
	modifiedReq.Params = cloneURLValues(apiReq.Params)

	rawURL := trimControlChars(modifiedReq.URL)
	modifiedReq.URL = rawURL

	var rawQuery string
	u, err := url.Parse(rawURL)
	if err != nil {
		if repaired := escapeInvalidURLBytes(rawURL); repaired != rawURL {
			if repairedURL, repairedErr := url.Parse(repaired); repairedErr == nil {
				u, err = repairedURL, nil
				modifiedReq.URL = repairedURL.String()
			}
		}
	}
	switch {
	case err == nil && u != nil && u.RawQuery != "":
		rawQuery = u.RawQuery
		u.RawQuery = ""
		modifiedReq.URL = u.String()
	case err != nil || u == nil:
		// 整个 URL 无法解析时，至少保留 "?" 之后的查询串，配合显式 Params
		// 继续注入，而不是在解析阶段放弃探测。
		if base, query, found := strings.Cut(rawURL, "?"); found {
			modifiedReq.URL = base
			rawQuery = query
		}
	}

	if rawQuery != "" {
		// ParseQuery 遇到非法转义时仍会返回已成功解析的参数；显式 Params
		// 优先于 URL 中的同名参数，避免覆盖调用方传入的 fuzz 目标。
		queryParams, _ := url.ParseQuery(rawQuery)
		modifiedReq.Params = mergeURLValues(queryParams, modifiedReq.Params)
	}

	// 使用配置的参数关键词，如果为空则使用默认值
	if len(paramKeywords) == 0 {
		paramKeywords = defaultLFIParamKeywords
	}

	// 检查是否有包含关键词的参数
	hasRelevantParam := false
	for paramName := range modifiedReq.Params {
		paramNameLower := strings.ToLower(paramName)
		for _, kw := range paramKeywords {
			if strings.Contains(paramNameLower, strings.ToLower(kw)) {
				hasRelevantParam = true
				break
			}
		}
		if hasRelevantParam {
			break
		}
	}

	// 如果没有相关参数，返回原始请求（不进行测试）
	if !hasRelevantParam {
		return modifiedReq
	}

	// 只在包含关键词的参数中注入载荷
	for paramName := range modifiedReq.Params {
		paramNameLower := strings.ToLower(paramName)
		for _, kw := range paramKeywords {
			if strings.Contains(paramNameLower, strings.ToLower(kw)) {
				modifiedReq.Params[paramName] = []string{payload}
				break // 命中一个关键字就行
			}
		}
	}
	return modifiedReq
}

// cloneURLValues 返回参数表的深拷贝，避免注入时修改调用方共享的 map。
func cloneURLValues(values url.Values) url.Values {
	if values == nil {
		return nil
	}
	cloned := make(url.Values, len(values))
	for key, items := range values {
		cloned[key] = append([]string(nil), items...)
	}
	return cloned
}

// mergeURLValues 合并两组参数，override 中的同名参数优先。
func mergeURLValues(base, override url.Values) url.Values {
	if len(base) == 0 {
		return override
	}
	merged := make(url.Values, len(base)+len(override))
	for key, items := range base {
		merged[key] = append([]string(nil), items...)
	}
	for key, items := range override {
		merged[key] = append([]string(nil), items...)
	}
	return merged
}

// trimControlChars 去掉 URL 两端的控制字符（换行、制表符等）。
func trimControlChars(raw string) string {
	return strings.TrimFunc(raw, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	})
}

const upperHexDigits = "0123456789ABCDEF"

// escapeInvalidURLBytes 将 net/url 不接受的裸 "%" 和控制字符转义为合法的
// 百分号编码，其余字节保持不变。
func escapeInvalidURLBytes(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '%' && !hasURLHexEscape(raw[i:]):
			b.WriteString("%25")
		case c < 0x20 || c == 0x7f:
			b.WriteByte('%')
			b.WriteByte(upperHexDigits[c>>4])
			b.WriteByte(upperHexDigits[c&0x0f])
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// hasURLHexEscape 判断 remaining 是否以 "%" + 两个十六进制字符开头。
func hasURLHexEscape(remaining string) bool {
	return len(remaining) >= 3 && isHexByte(remaining[1]) && isHexByte(remaining[2])
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// isLFIResponse 检查响应是否表明 LFI 成功（使用配置的匹配关键词）
func isLFIResponse(body string, matchKeywords []string) bool {
	// 使用配置中的匹配关键词
	if len(matchKeywords) == 0 {
		// 如果配置为空，使用默认特征
		matchKeywords = []string{
			"root:x:",
			"[fonts]",
			"[extensions]",
		}
	}

	bodyLower := strings.ToLower(body)

	// 检查是否包含配置的匹配关键词
	for _, keyword := range matchKeywords {
		if strings.Contains(bodyLower, strings.ToLower(keyword)) {
			return true
		}
	}

	return false
}

// containsFileSystemError 检查是否包含文件系统相关错误
func containsFileSystemError(body string) bool {
	errorPatterns := []string{
		"no such file or directory",
		"file not found",
		"invalid path",
		"directory traversal",
		"path traversal",
		"../",
		"..\\",
		"cannot find",
		"failed to open",
	}

	bodyLower := strings.ToLower(body)

	for _, pattern := range errorPatterns {
		if strings.Contains(bodyLower, pattern) {
			return true
		}
	}

	return false
}

// isLFIMatchedByRegex 使用正则表达式匹配响应体
func isLFIMatchedByRegex(body string, regexPatterns []string) bool {
	if len(regexPatterns) == 0 {
		return false
	}

	for _, pattern := range regexPatterns {
		matched, err := regexp.MatchString(pattern, body)
		if err == nil && matched {
			return true
		}
	}
	return false
}

// isLFIMatchedByWords 使用关键词匹配响应体
func isLFIMatchedByWords(body string, words []string, condition string) bool {
	if len(words) == 0 {
		return false
	}

	bodyLower := strings.ToLower(body)

	// 默认使用 or 条件
	if condition == "" {
		condition = "or"
	}

	if condition == "and" {
		// 所有关键词都需要匹配
		for _, word := range words {
			if !strings.Contains(bodyLower, strings.ToLower(word)) {
				return false
			}
		}
		return true
	} else {
		// or: 任意一个关键词匹配即可
		for _, word := range words {
			if strings.Contains(bodyLower, strings.ToLower(word)) {
				return true
			}
		}
		return false
	}
}
