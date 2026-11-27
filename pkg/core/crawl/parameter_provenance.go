package crawl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

type ProvenanceSourceType string

const (
	SourceDOMInput         ProvenanceSourceType = "dom-input"
	SourceLocalStorage     ProvenanceSourceType = "local-storage"
	SourcePreviousResponse ProvenanceSourceType = "previous-response"
	SourceConstant         ProvenanceSourceType = "constant"
	SourceUnknown          ProvenanceSourceType = "unknown"
)

type ParameterProvenance struct {
	ID           string               `json:"id"`
	RequestID    string               `json:"requestId"`
	Name         string               `json:"name"`
	Location     string               `json:"location"`
	SourceType   ProvenanceSourceType `json:"sourceType"`
	SourceRef    string               `json:"sourceRef,omitempty"`
	SourcePath   string               `json:"sourcePath,omitempty"`
	ValuePreview string               `json:"valuePreview,omitempty"`
	ValueHash    string               `json:"valueHash,omitempty"`
	Dynamic      bool                 `json:"dynamic"`
	Required     bool                 `json:"required"`
	Mutable      bool                 `json:"mutable"`
	Confidence   string               `json:"confidence"`
}

type DOMValueObservation struct {
	Selector  string    `json:"selector"`
	FieldName string    `json:"fieldName,omitempty"`
	Value     string    `json:"-"`
	Timestamp time.Time `json:"timestamp"`
}

type StorageObservation struct {
	Kind      string    `json:"kind"`
	Key       string    `json:"key"`
	Value     string    `json:"-"`
	Timestamp time.Time `json:"timestamp"`
}

type ResponseFieldObservation struct {
	RequestID string    `json:"requestId"`
	Path      string    `json:"path"`
	Value     string    `json:"-"`
	Timestamp time.Time `json:"timestamp"`
}

type ParameterBinding struct {
	RequestID  string
	Name       string
	Location   string
	Value      string
	SourceType ProvenanceSourceType
	SourceRef  string
	SourcePath string
	Dynamic    bool
	Mutable    bool
}

// ParameterProvenanceTracker performs bounded, value-based association. It
// intentionally does not scan or instrument the whole JavaScript program.
type ParameterProvenanceTracker struct {
	mu        sync.Mutex
	window    time.Duration
	dom       []DOMValueObservation
	storage   []StorageObservation
	responses []ResponseFieldObservation
	items     map[string][]ParameterProvenance
}

func NewParameterProvenanceTracker(window time.Duration) *ParameterProvenanceTracker {
	if window <= 0 {
		window = 10 * time.Second
	}
	return &ParameterProvenanceTracker{window: window, items: make(map[string][]ParameterProvenance)}
}

func (t *ParameterProvenanceTracker) ObserveDOMInput(observation DOMValueObservation) {
	if t == nil || strings.TrimSpace(observation.Value) == "" {
		return
	}
	if observation.Timestamp.IsZero() {
		observation.Timestamp = time.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dom = append(t.dom, observation)
	t.trimLocked(observation.Timestamp)
}

func (t *ParameterProvenanceTracker) ObserveLocalStorage(observation StorageObservation) {
	if t == nil || strings.TrimSpace(observation.Key) == "" {
		return
	}
	if observation.Timestamp.IsZero() {
		observation.Timestamp = time.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.storage = append(t.storage, observation)
	t.trimLocked(observation.Timestamp)
}

func (t *ParameterProvenanceTracker) ObserveResponseField(observation ResponseFieldObservation) {
	if t == nil || strings.TrimSpace(observation.Path) == "" || strings.TrimSpace(observation.Value) == "" {
		return
	}
	if observation.Timestamp.IsZero() {
		observation.Timestamp = time.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.responses = append(t.responses, observation)
	t.trimLocked(observation.Timestamp)
}

// BindRequestParameter associates a request field with the most recent exact
// value source inside the bounded observation window.
func (t *ParameterProvenanceTracker) BindRequestParameter(binding ParameterBinding) ParameterProvenance {
	if t == nil {
		return provenanceFor(binding, SourceUnknown, "", "", "low")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	value := binding.Value
	now := time.Now()
	if source, ref, path, ok := t.matchDOMLocked(value, now); ok {
		return t.saveLocked(binding, source, ref, path, "high")
	}
	if source, ref, path, ok := t.matchStorageLocked(value, now); ok {
		return t.saveLocked(binding, source, ref, path, "high")
	}
	if source, ref, path, ok := t.matchResponseLocked(value, now); ok {
		return t.saveLocked(binding, source, ref, path, "medium")
	}
	// Some frameworks normalize or serialize values before the request reaches
	// the browser boundary. In that case retain a lower-confidence field/key
	// association instead of losing the source entirely.
	if source, ref, path, ok := t.matchDOMNameLocked(binding.Name, now); ok {
		return t.saveLocked(binding, source, ref, path, "medium")
	}
	if source, ref, path, ok := t.matchStorageKeyLocked(binding.Name, now); ok {
		return t.saveLocked(binding, source, ref, path, "medium")
	}
	return t.saveLocked(binding, SourceUnknown, "", "", "low")
}

func (t *ParameterProvenanceTracker) Provenance(requestID string) []ParameterProvenance {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]ParameterProvenance(nil), t.items[requestID]...)
}

func (t *ParameterProvenanceTracker) saveLocked(binding ParameterBinding, source ProvenanceSourceType, ref, path, confidence string) ParameterProvenance {
	p := provenanceFor(binding, source, ref, path, confidence)
	p.ID = fmt.Sprintf("prov_%x", sha256.Sum256([]byte(binding.RequestID+"\x00"+binding.Location+"\x00"+binding.Name+"\x00"+string(source)+"\x00"+path)))[:16]
	t.items[binding.RequestID] = append(t.items[binding.RequestID], p)
	return p
}

func provenanceFor(b ParameterBinding, source ProvenanceSourceType, ref, path, confidence string) ParameterProvenance {
	p := ParameterProvenance{RequestID: b.RequestID, Name: b.Name, Location: b.Location, SourceType: source, SourceRef: ref, SourcePath: path, ValueHash: hashValue(b.Value), Dynamic: b.Dynamic, Mutable: b.Mutable, Confidence: confidence}
	if len(b.Value) <= 128 {
		p.ValuePreview = b.Value
	}
	return p
}

func hashValue(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }

func (t *ParameterProvenanceTracker) matchDOMLocked(value string, now time.Time) (ProvenanceSourceType, string, string, bool) {
	for i := len(t.dom) - 1; i >= 0; i-- {
		o := t.dom[i]
		if withinWindow(now, o.Timestamp, t.window) && o.Value == value {
			return SourceDOMInput, o.Selector, o.FieldName, true
		}
	}
	return "", "", "", false
}
func (t *ParameterProvenanceTracker) matchDOMNameLocked(name string, now time.Time) (ProvenanceSourceType, string, string, bool) {
	for i := len(t.dom) - 1; i >= 0; i-- {
		o := t.dom[i]
		if withinWindow(now, o.Timestamp, t.window) && (o.FieldName == name || o.Selector == name || strings.TrimPrefix(o.Selector, "#") == name) {
			return SourceDOMInput, o.Selector, o.FieldName, true
		}
	}
	return "", "", "", false
}
func (t *ParameterProvenanceTracker) matchStorageKeyLocked(name string, now time.Time) (ProvenanceSourceType, string, string, bool) {
	for i := len(t.storage) - 1; i >= 0; i-- {
		o := t.storage[i]
		if withinWindow(now, o.Timestamp, t.window) && o.Key == name {
			return SourceLocalStorage, o.Key, o.Key, true
		}
	}
	return "", "", "", false
}
func (t *ParameterProvenanceTracker) matchStorageLocked(value string, now time.Time) (ProvenanceSourceType, string, string, bool) {
	for i := len(t.storage) - 1; i >= 0; i-- {
		o := t.storage[i]
		if withinWindow(now, o.Timestamp, t.window) && o.Value == value {
			return SourceLocalStorage, o.Key, o.Key, true
		}
	}
	return "", "", "", false
}
func (t *ParameterProvenanceTracker) matchResponseLocked(value string, now time.Time) (ProvenanceSourceType, string, string, bool) {
	for i := len(t.responses) - 1; i >= 0; i-- {
		o := t.responses[i]
		if withinWindow(now, o.Timestamp, t.window) && o.Value == value {
			return SourcePreviousResponse, o.RequestID, o.Path, true
		}
	}
	return "", "", "", false
}
func withinWindow(now, then time.Time, window time.Duration) bool {
	d := now.Sub(then)
	return d >= 0 && d <= window
}
func (t *ParameterProvenanceTracker) trimLocked(now time.Time) {
	cutoff := now.Add(-t.window)
	keepDOM := t.dom[:0]
	for _, o := range t.dom {
		if o.Timestamp.After(cutoff) {
			keepDOM = append(keepDOM, o)
		}
	}
	t.dom = keepDOM
	keepStorage := t.storage[:0]
	for _, o := range t.storage {
		if o.Timestamp.After(cutoff) {
			keepStorage = append(keepStorage, o)
		}
	}
	t.storage = keepStorage
	keepResp := t.responses[:0]
	for _, o := range t.responses {
		if o.Timestamp.After(cutoff) {
			keepResp = append(keepResp, o)
		}
	}
	t.responses = keepResp
}

// BindJSONFields binds top-level JSON fields without exposing their raw values
// in the public provenance object. Nested field support is added in phase two.
func (t *ParameterProvenanceTracker) BindJSONFields(requestID string, body []byte) []ParameterProvenance {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return nil
	}
	result := make([]ParameterProvenance, 0, len(fields))
	for name, raw := range fields {
		var value string
		if json.Unmarshal(raw, &value) != nil {
			value = string(raw)
		}
		result = append(result, t.BindRequestParameter(ParameterBinding{RequestID: requestID, Name: name, Location: "json", Value: value, Mutable: true}))
	}
	return result
}

func BindQueryFields(t *ParameterProvenanceTracker, requestID, rawURL string) []ParameterProvenance {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var result []ParameterProvenance
	for name, values := range parsed.Query() {
		for _, value := range values {
			result = append(result, t.BindRequestParameter(ParameterBinding{RequestID: requestID, Name: name, Location: "query", Value: value, Mutable: true}))
		}
	}
	return result
}
