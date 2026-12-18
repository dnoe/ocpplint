package conformance

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNIT986ProfileValidationAndCronPOST(t *testing.T) {
	if _, err := Run(context.Background(), Config{Profile: "bogus"}); err == nil {
		t.Fatal("expected error for invalid profile")
	}
	if _, err := Run(context.Background(), Config{Profile: "public"}); err == nil {
		t.Fatal("expected error when profile=public without URLs")
	}
	if _, err := Run(context.Background(), Config{Profile: "all", RequireAuth: true}); err == nil {
		t.Fatal("expected error when profile=all without URLs")
	}

	var cronMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz", "/llms.txt", "/openapi.json", "/sitemap.xml", "/robots.txt":
			w.WriteHeader(http.StatusOK)
		case "/varz", "/statusz":
			w.WriteHeader(http.StatusForbidden)
		case "/internal/cron/flush-meters":
			cronMethod = r.Method
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		case "/v1/demo/inspect":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Profile: "public",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("expected public conformance run to pass, got %+v", rep)
	}
	if cronMethod != http.MethodPost {
		t.Fatalf("expected POST /internal/cron/flush-meters, got %q", cronMethod)
	}
}
