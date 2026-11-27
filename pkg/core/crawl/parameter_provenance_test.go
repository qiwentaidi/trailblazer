package crawl

import (
	"testing"
	"time"
)

func TestParameterProvenanceBindsDOMInput(t *testing.T) {
	now := time.Now()
	tracker := NewParameterProvenanceTracker(time.Minute)
	tracker.ObserveDOMInput(DOMValueObservation{Selector: "#prompt", FieldName: "prompt", Value: "hello", Timestamp: now})
	got := tracker.BindRequestParameter(ParameterBinding{RequestID: "r1", Name: "prompt", Location: "json", Value: "hello", Mutable: true})
	if got.SourceType != SourceDOMInput || got.SourceRef != "#prompt" || got.Confidence != "high" {
		t.Fatalf("provenance = %+v", got)
	}
	if got.ValuePreview != "hello" || got.ValueHash == "" {
		t.Fatalf("value evidence missing: %+v", got)
	}
}

func TestParameterProvenanceBindsLocalStorage(t *testing.T) {
	tracker := NewParameterProvenanceTracker(time.Minute)
	tracker.ObserveLocalStorage(StorageObservation{Kind: "localStorage", Key: "projectId", Value: "p-1", Timestamp: time.Now()})
	got := tracker.BindRequestParameter(ParameterBinding{RequestID: "r2", Name: "projectId", Location: "query", Value: "p-1"})
	if got.SourceType != SourceLocalStorage || got.SourceRef != "projectId" {
		t.Fatalf("provenance = %+v", got)
	}
}

func TestParameterProvenanceBindsPreviousResponseField(t *testing.T) {
	tracker := NewParameterProvenanceTracker(time.Minute)
	tracker.ObserveResponseField(ResponseFieldObservation{RequestID: "r0", Path: "data.project.id", Value: "p-1", Timestamp: time.Now()})
	got := tracker.BindRequestParameter(ParameterBinding{RequestID: "r1", Name: "id", Location: "path", Value: "p-1"})
	if got.SourceType != SourcePreviousResponse || got.SourceRef != "r0" || got.SourcePath != "data.project.id" {
		t.Fatalf("provenance = %+v", got)
	}
}

func TestParameterProvenanceJSONFieldsAndExpiry(t *testing.T) {
	tracker := NewParameterProvenanceTracker(time.Millisecond)
	tracker.ObserveDOMInput(DOMValueObservation{Selector: "#old", Value: "stale", Timestamp: time.Now().Add(-time.Second)})
	if got := tracker.BindJSONFields("r3", []byte(`{"prompt":"fresh","count":2}`)); len(got) != 2 {
		t.Fatalf("bindings = %+v", got)
	}
	if got := tracker.BindRequestParameter(ParameterBinding{RequestID: "r4", Name: "old", Location: "json", Value: "stale"}); got.SourceType != SourceUnknown {
		t.Fatalf("expired source = %+v", got)
	}
}
