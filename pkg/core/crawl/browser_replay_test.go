package crawl

import (
	"context"
	"testing"
	"time"
)

func TestReplayNetworkRecordInBrowserRequiresRequestIdentity(t *testing.T) {
	if _, err := ReplayNetworkRecordInBrowser(context.Background(), NetworkRecord{}, time.Second); err == nil {
		t.Fatal("expected missing URL/method error")
	}
}

func TestReplayNetworkRecordInBrowserUsesInitiatingPageFallback(t *testing.T) {
	if got := firstNonEmptyReplayPage("", "https://example.test/api/items"); got != "https://example.test/api/items" {
		t.Fatalf("fallback page = %q", got)
	}
	if got := firstNonEmptyReplayPage("https://example.test/app", "https://example.test/api/items"); got != "https://example.test/app" {
		t.Fatalf("initiating page = %q", got)
	}
}
