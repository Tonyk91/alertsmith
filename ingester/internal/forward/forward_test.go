package forward

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tonyk91/alertsmith/ingester/internal/normalise"
)

func events(n int) []*normalise.Event {
	out := make([]*normalise.Event, n)
	for i := range out {
		out[i] = &normalise.Event{ID: "e", Source: normalise.FalconEDR,
			Fields: map[string]any{"host.name": "h"}}
	}
	return out
}

func sinkFor(url string) *HTTPSink {
	s := NewHTTPSink(url)
	s.Client = &http.Client{Timeout: 2 * time.Second}
	return s
}

func TestSendSucceeds(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	if err := sinkFor(ts.URL).Send(context.Background(), events(3)); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestEmptyBatchDoesNotCallUpstream(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
	}))
	defer ts.Close()

	if err := sinkFor(ts.URL).Send(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("calls = %d, want 0", calls)
	}
}

func TestServerErrorIsRetried(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	if err := sinkFor(ts.URL).Send(context.Background(), events(1)); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3 (two failures then success)", calls)
	}
}

// A malformed batch will be just as malformed next time. Retrying it turns one
// broken producer into sustained load against an upstream that is already
// saying no.
func TestClientErrorIsNotRetried(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer ts.Close()

	if err := sinkFor(ts.URL).Send(context.Background(), events(1)); err == nil {
		t.Fatal("want error for 400")
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (no retry on 4xx)", calls)
	}
}

func TestRateLimitIsRetried(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	if err := sinkFor(ts.URL).Send(context.Background(), events(1)); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestGivesUpAfterMaxRetries(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ts.Close()

	s := sinkFor(ts.URL)
	s.MaxRetries = 2
	if err := s.Send(context.Background(), events(1)); err == nil {
		t.Fatal("want error after exhausting retries")
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3 (initial plus two retries)", calls)
	}
}

func TestCancelledContextStopsRetrying(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if err := sinkFor(ts.URL).Send(ctx, events(1)); err == nil {
		t.Fatal("want error when the context expires mid-retry")
	}
}

func TestDiscardSinkCounts(t *testing.T) {
	d := &DiscardSink{}
	if err := d.Send(context.Background(), events(4)); err != nil {
		t.Fatal(err)
	}
	if d.Count != 4 {
		t.Fatalf("Count = %d, want 4", d.Count)
	}
}
