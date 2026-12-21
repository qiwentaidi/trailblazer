package vuln

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/go-resty/resty/v2"
)

// BuildRawResponse renders a captured response as a complete HTTP message.
// Detectors report their evidence in this form so scan findings always retain
// the status line, response headers and body together.
func BuildRawResponse(proto, status string, header http.Header, body []byte) string {
	proto = strings.TrimSpace(proto)
	if proto == "" {
		proto = "HTTP/1.1"
	}
	status = strings.TrimSpace(status)
	if status == "" {
		return string(body)
	}

	var builder strings.Builder
	builder.WriteString(proto)
	builder.WriteByte(' ')
	builder.WriteString(status)
	builder.WriteString("\r\n")
	if len(header) > 0 {
		_ = header.Write(&builder)
	}
	builder.WriteString("\r\n")
	builder.Write(body)
	return builder.String()
}

// BuildRawResponseFromResty builds a complete raw HTTP response from a
// resty response and the body bytes already read from it.
func BuildRawResponseFromResty(resp *resty.Response, body []byte) string {
	if resp == nil {
		return string(body)
	}
	return BuildRawResponse(resp.Proto(), resp.Status(), resp.Header(), body)
}

// BuildRawResponseFromRecord builds a complete raw HTTP response from the
// status code, headers and body captured by the browser crawl layer.
func BuildRawResponseFromRecord(statusCode int, header map[string]string, body string) string {
	if statusCode < 100 || statusCode > 999 {
		return body
	}
	headers := make(http.Header, len(header))
	for key, value := range header {
		headers[key] = append(headers[key], value)
	}
	status := strconv.Itoa(statusCode)
	if text := http.StatusText(statusCode); text != "" {
		status += " " + text
	}
	return BuildRawResponse("HTTP/1.1", status, headers, []byte(body))
}

// HasHTTPResponseStatusLine reports whether raw starts with an HTTP status
// line instead of being a response body only.
func HasHTTPResponseStatusLine(raw string) bool {
	line := raw
	if index := strings.IndexAny(line, "\r\n"); index >= 0 {
		line = line[:index]
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return false
	}
	code := fields[1]
	if len(code) != 3 {
		return false
	}
	for _, char := range code {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

// RawResponseBody returns the body portion of a raw HTTP response. Response
// evidence that was stored as a body only is returned unchanged.
func RawResponseBody(raw string) string {
	if !HasHTTPResponseStatusLine(raw) {
		return raw
	}
	if index := strings.Index(raw, "\r\n\r\n"); index >= 0 {
		return raw[index+4:]
	}
	if index := strings.Index(raw, "\n\n"); index >= 0 {
		return raw[index+2:]
	}
	return ""
}
