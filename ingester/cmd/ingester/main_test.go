package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Tonyk91/alertsmith/ingester/internal/forward"
	"github.com/Tonyk91/alertsmith/ingester/internal/normalise"
)

type recordingSink struct {
	batches [][]*normalise.Event
	err     error
}

func (r *recordingSink) Send(_ context.Context, events []*normalise.Event) error {
	if r.err != nil {
		return r.err
	}
	r.batches = append(r.batches, events)
	return nil
}

func newTestServer(sink forward.Sink) *httptest.Server {
	s := &server{sink: sink, log: slog.New(slog.DiscardHandler)}
	return httptest.NewServer(newMux(s))
}

func post(t *testing.T, ts *httptest.Server, path, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestIngestNormalisesAndForwards(t *testing.T) {
	sink := &recordingSink{}
	ts := newTestServer(sink)
	defer ts.Close()

	body := `[{"event_id":"1","hostname":"srv-core-01","image_file_name":"C:\\a\\b.exe"}]`
	resp := post(t, ts, "/ingest/falcon-edr", body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var out ingestResponse
	json.NewDecoder(resp.Body).Decode(&out)
	if out.Normalised != 1 || out.Rejected != 0 {
		t.Fatalf("got %+v", out)
	}
	if len(sink.batches) != 1 || len(sink.batches[0]) != 1 {
		t.Fatalf("sink received %d batches", len(sink.batches))
	}
	if got := sink.batches[0][0].Fields["host.name"]; got != "srv-core-01" {
		t.Errorf("host.name = %v", got)
	}
}

// A batch with one bad document must still deliver the good ones. Failing the
// whole batch is how a single misbehaving producer blinds the detection layer.
func TestPartialBatchStillForwardsGoodDocuments(t *testing.T) {
	sink := &recordingSink{}
	ts := newTestServer(sink)
	defer ts.Close()

	body := `[{"event_id":"1","hostname":"h1"},{"event_id":"2"},{"event_id":"3","hostname":"h3"}]`
	resp := post(t, ts, "/ingest/falcon-edr", body)
	defer resp.Body.Close()

	var out ingestResponse
	json.NewDecoder(resp.Body).Decode(&out)

	if out.Received != 3 || out.Normalised != 2 || out.Rejected != 1 {
		t.Fatalf("got %+v, want received=3 normalised=2 rejected=1", out)
	}
	if len(out.Errors) != 1 || !strings.Contains(out.Errors[0], "doc[1]") {
		t.Fatalf("errors should name the failing index, got %v", out.Errors)
	}
}

func TestUnknownSourceIsClientError(t *testing.T) {
	ts := newTestServer(&recordingSink{})
	defer ts.Close()

	resp := post(t, ts, "/ingest/not-a-source", `[{"event_id":"1","hostname":"h"}]`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestInvalidJSONIsClientError(t *testing.T) {
	ts := newTestServer(&recordingSink{})
	defer ts.Close()

	resp := post(t, ts, "/ingest/falcon-edr", `{not json`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestDownstreamFailureIsBadGateway(t *testing.T) {
	ts := newTestServer(&recordingSink{err: context.DeadlineExceeded})
	defer ts.Close()

	resp := post(t, ts, "/ingest/falcon-edr", `[{"event_id":"1","hostname":"h"}]`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
}

func TestHealthListsSources(t *testing.T) {
	ts := newTestServer(&recordingSink{})
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var out struct {
		Status  string   `json:"status"`
		Sources []string `json:"sources"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if out.Status != "ok" || len(out.Sources) != 5 {
		t.Fatalf("got %+v, want ok and 5 sources", out)
	}
}

func TestGetOnIngestIsRejected(t *testing.T) {
	ts := newTestServer(&recordingSink{})
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/ingest/falcon-edr")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
}

// An empty batch to a misspelled source produces no documents and therefore no
// parse errors. Inferring the source's validity from the results let this
// return 200 forever, so the check moved ahead of parsing.
func TestUnknownSourceWithEmptyBatchIsStillRejected(t *testing.T) {
	ts := newTestServer(&recordingSink{})
	defer ts.Close()

	resp := post(t, ts, "/ingest/not-a-source", `[]`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestKnownSourceWithEmptyBatchSucceeds(t *testing.T) {
	ts := newTestServer(&recordingSink{})
	defer ts.Close()

	resp := post(t, ts, "/ingest/falcon-edr", `[]`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}
