package headless

// API lifecycle against httptest: invalid link → 400, valid link → relay
// starts and lists, DELETE stops it. The relay binds a loopback port; the
// node itself is never dialed in this test.

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIRelayLifecycle(t *testing.T) {
	m := NewManager()
	ts := httptest.NewServer(m.Handler(slog.Default()))
	defer ts.Close()

	// 1. Invalid link → 400 with error message.
	res, err := http.Post(ts.URL+"/api/relays", "application/json",
		strings.NewReader(`{"link":"nonsense://x","port":20901}`))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid link: want 400, got %d (%v)", res.StatusCode, body)
	}

	// 2. Valid link (socks5 to a dead port: the relay binds regardless).
	res2, err := http.Post(ts.URL+"/api/relays", "application/json",
		strings.NewReader(`{"link":"socks5://127.0.0.1:1#test-node","port":20901}`))
	if err != nil {
		t.Fatal(err)
	}
	var started map[string]any
	_ = json.NewDecoder(res2.Body).Decode(&started)
	res2.Body.Close()
	if res2.StatusCode != http.StatusOK || started["ok"] != true {
		t.Fatalf("start: %d %v", res2.StatusCode, started)
	}

	// 3. Duplicate port → 400.
	res3, _ := http.Post(ts.URL+"/api/relays", "application/json",
		strings.NewReader(`{"link":"socks5://127.0.0.1:1#dup","port":20901}`))
	res3.Body.Close()
	if res3.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate port: want 400, got %d", res3.StatusCode)
	}

	// 4. List shows the relay.
	res4, _ := http.Get(ts.URL + "/api/relays")
	var list []map[string]any
	_ = json.NewDecoder(res4.Body).Decode(&list)
	res4.Body.Close()
	if len(list) != 1 || list[0]["port"].(float64) != 20901 || list[0]["protocol"] != "socks5" {
		t.Fatalf("list: %v", list)
	}

	// 5. Dashboard HTML served.
	res5, _ := http.Get(ts.URL + "/")
	if res5.StatusCode != http.StatusOK || !strings.Contains(res5.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("dashboard: %d", res5.StatusCode)
	}
	res5.Body.Close()

	// 6. DELETE stops it; second DELETE → 404.
	req6, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/relays/20901", nil)
	res6, _ := http.DefaultClient.Do(req6)
	res6.Body.Close()
	if res6.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d", res6.StatusCode)
	}
	req7, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/relays/20901", nil)
	res7, _ := http.DefaultClient.Do(req7)
	res7.Body.Close()
	if res7.StatusCode != http.StatusNotFound {
		t.Fatalf("second delete: want 404, got %d", res7.StatusCode)
	}
}

func TestProbeBadTarget(t *testing.T) {
	m := NewManager()
	out := m.probe("nonsense://x", "h:1")
	if out["ok"] != false {
		t.Fatal("probe of invalid link should fail")
	}
}
