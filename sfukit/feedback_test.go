package sfukit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSendFeedback(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/feedback" || r.Header.Get("Authorization") != "Bearer key" {
			t.Errorf("unexpected %s %s %q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"id":"fb_1","received":true,"duplicate":false,"redacted":0}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "key")
	out, err := c.SendFeedback(context.Background(), FeedbackReport{Kind: "recommendation", Title: "Add an example", Reporter: &FeedbackFrom{Type: "agent", Name: "Claude"}})
	if err != nil || out["id"] != "fb_1" {
		t.Fatalf("got %v %v", out, err)
	}
	if got["title"] != "Add an example" || got["sdk"].(map[string]any)["name"] != "appsocom-go" || got["reporter"].(map[string]any)["name"] != "Claude" {
		t.Fatalf("body %v", got)
	}
}

func TestServerErrorsAreReportedOnce(t *testing.T) {
	got := make(chan map[string]any, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feedback" {
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			got <- b
			w.WriteHeader(201)
			return
		}
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"error":"internal error"}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "key")
	for i := 0; i < 2; i++ {
		if _, err := c.ListParticipants(context.Background(), "maths-7b"); err == nil {
			t.Fatal("want an error")
		}
	}
	b := <-got
	if b["title"] != "500 on GET /rooms/:id" || b["area"] != "api" {
		t.Fatalf("report %v", b)
	}
	select {
	case extra := <-got:
		t.Fatalf("reported twice: %v", extra)
	case <-time.After(300 * time.Millisecond):
	}
	if RouteOf("/rooms/r1/participants/u-1?x=1") != "/rooms/:id/participants/:id" || RouteOf("/tokens") != "/tokens" {
		t.Fatal(RouteOf("/rooms/r1/participants/u-1"))
	}
}
