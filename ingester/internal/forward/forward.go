// Package forward ships normalised events to the detection service.
package forward

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/Tonyk91/alertsmith/ingester/internal/normalise"
)

// Sink accepts normalised events.
type Sink interface {
	Send(ctx context.Context, events []*normalise.Event) error
}

// HTTPSink posts batches to the detection service.
type HTTPSink struct {
	Endpoint   string
	Client     *http.Client
	MaxRetries int
}

// NewHTTPSink builds a sink with timeouts set. The default http.Client has no
// timeout at all, which on Cloud Run means a hung upstream holds an instance
// until the platform kills it.
func NewHTTPSink(endpoint string) *HTTPSink {
	return &HTTPSink{
		Endpoint:   endpoint,
		Client:     &http.Client{Timeout: 10 * time.Second},
		MaxRetries: 3,
	}
}

// Send posts the batch, retrying only what is worth retrying.
//
// 4xx other than 429 is not retried: the batch is malformed and will be just as
// malformed on the next attempt, so retrying turns one bad producer into a
// sustained load problem.
func (s *HTTPSink) Send(ctx context.Context, events []*normalise.Event) error {
	if len(events) == 0 {
		return nil
	}
	body, err := json.Marshal(events)
	if err != nil {
		return fmt.Errorf("marshal events: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt <= s.MaxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(math.Pow(2, float64(attempt-1))) * 200 * time.Millisecond
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint,
			bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := s.Client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()

		switch {
		case resp.StatusCode < 300:
			return nil
		case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode >= 500:
			lastErr = fmt.Errorf("upstream status %d", resp.StatusCode)
		default:
			return fmt.Errorf("upstream rejected batch with status %d (not retried)",
				resp.StatusCode)
		}
	}
	return fmt.Errorf("giving up after %d attempts: %w", s.MaxRetries+1, lastErr)
}

// DiscardSink drops everything. Used when no endpoint is configured, so the
// service still normalises and reports counts rather than refusing to start.
type DiscardSink struct{ Count int }

func (d *DiscardSink) Send(_ context.Context, events []*normalise.Event) error {
	d.Count += len(events)
	return nil
}
