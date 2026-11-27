package crawl

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

const parameterProvenanceBrowserScript = `(function(){try{
  window.__trailblazerProvenance=window.__trailblazerProvenance||[];
  function record(e){try{window.__trailblazerProvenance.push(e)}catch(_){} }
  document.addEventListener('input',function(e){var t=e.target;if(t&&t.matches&&t.matches('input,textarea,select'))record({kind:'dom',selector:t.id?'#'+t.id:(t.name?'[name="'+t.name+'"]':''),fieldName:t.name||t.id||'',value:String(t.value||''),ts:Date.now()})},true);
  document.addEventListener('change',function(e){var t=e.target;if(t&&t.matches&&t.matches('input,textarea,select'))record({kind:'dom',selector:t.id?'#'+t.id:(t.name?'[name="'+t.name+'"]':''),fieldName:t.name||t.id||'',value:String(t.value||''),ts:Date.now()})},true);
  ['localStorage','sessionStorage'].forEach(function(kind){try{var s=window[kind],orig=s.setItem;s.setItem=function(k,v){record({kind:'storage',storageKind:kind,key:String(k),value:String(v),ts:Date.now()});return orig.apply(this,arguments)};var get=s.getItem;s.getItem=function(k){var v=get.apply(this,arguments);if(v!==null)record({kind:'storage',storageKind:kind,key:String(k),value:String(v),ts:Date.now()});return v}}catch(_){} });
}catch(_){}})();`

type browserProvenanceEvent struct {
	Kind, Selector, FieldName, Value, StorageKind, Key string
	TS                                                 int64 `json:"ts"`
}

func capturePageProvenance(ctx context.Context, tracker *ParameterProvenanceTracker, requestID, body, rawURL string) {
	if tracker == nil || strings.TrimSpace(requestID) == "" {
		return
	}
	var events []browserProvenanceEvent
	if err := chromedp.Evaluate(`(window.__trailblazerProvenance||[])`, &events).Do(ctx); err == nil {
		for _, e := range events {
			at := time.UnixMilli(e.TS)
			if at.IsZero() {
				at = time.Now()
			}
			if e.Kind == "dom" {
				tracker.ObserveDOMInput(DOMValueObservation{Selector: e.Selector, FieldName: e.FieldName, Value: e.Value, Timestamp: at})
			}
			if e.Kind == "storage" {
				tracker.ObserveLocalStorage(StorageObservation{Kind: e.StorageKind, Key: e.Key, Value: e.Value, Timestamp: at})
			}
		}
	}
	var current []browserProvenanceEvent
	if err := chromedp.Evaluate(`(()=>{const a=[];for(const e of document.querySelectorAll('input,textarea,select'))a.push({kind:'dom',selector:e.id?'#'+e.id:'',fieldName:e.name||e.id||'',value:String(e.value||''),ts:Date.now()});for(const k of ['localStorage','sessionStorage']){try{const s=window[k];for(let i=0;i<s.length;i++){const key=s.key(i);a.push({kind:'storage',storageKind:k,key:key,value:String(s.getItem(key)||''),ts:Date.now()})}}catch(_){}}return a})()`, &current).Do(ctx); err == nil {
		events = append(events, current...)
		for _, e := range current {
			at := time.UnixMilli(e.TS)
			if e.Kind == "dom" {
				tracker.ObserveDOMInput(DOMValueObservation{Selector: e.Selector, FieldName: e.FieldName, Value: e.Value, Timestamp: at})
			}
			if e.Kind == "storage" {
				tracker.ObserveLocalStorage(StorageObservation{Kind: e.StorageKind, Key: e.Key, Value: e.Value, Timestamp: at})
			}
		}
	}
	for _, p := range BindQueryFields(tracker, requestID, rawURL) {
		_ = p
	}
	for _, p := range tracker.BindJSONFields(requestID, []byte(body)) {
		_ = p
	}
}

func observeResponseJSONFields(tracker *ParameterProvenanceTracker, requestID, body string, at time.Time) {
	if tracker == nil || strings.TrimSpace(body) == "" {
		return
	}
	var value any
	if json.Unmarshal([]byte(body), &value) != nil {
		return
	}
	var walk func(string, any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, n := range x {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, n)
			}
		case []any:
			for i, n := range x {
				walk(path+"["+string(rune('0'+i))+"]", n)
			}
		default:
			if s, ok := x.(string); ok && s != "" {
				tracker.ObserveResponseField(ResponseFieldObservation{RequestID: requestID, Path: path, Value: s, Timestamp: at})
			}
		}
	}
	walk("", value)
}

func provenanceQueryValues(rawURL string) url.Values {
	parsed, _ := url.Parse(rawURL)
	if parsed == nil {
		return nil
	}
	return parsed.Query()
}
