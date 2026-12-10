package conformance

import (
	"context"
	"testing"
)

func TestOfflineConformanceCorpus100Plus(t *testing.T) {
	corpus, err := LoadCorpus()
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if len(corpus.Cases) < 100 {
		t.Fatalf("expected >= 100 golden conformance vectors, got %d", len(corpus.Cases))
	}
	rep, err := Run(context.Background(), Config{Profile: "offline"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !rep.OK() || rep.Failed > 0 {
		for _, r := range rep.Results {
			if !r.Passed {
				t.Errorf("FAILED %s: %s", r.Name, r.Detail)
			}
		}
		t.Fatalf("offline conformance failed: passed=%d failed=%d", rep.Passed, rep.Failed)
	}
}
