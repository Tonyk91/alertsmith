// Command ingester receives raw log batches, normalises them and forwards them
// to the Alertsmith detection service.
//
// It runs on Cloud Run. Everything about the shape of this program follows from
// that: read PORT from the environment, bound the request body, shut down on
// SIGTERM within the platform's grace period, and never hold an instance open
// waiting on an upstream that is not answering.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Tonyk91/alertsmith/ingester/internal/forward"
	"github.com/Tonyk91/alertsmith/ingester/internal/normalise"
)

const (
	maxBodyBytes    = 8 << 20 // 8 MiB; a batch larger than this is a producer bug
	shutdownGrace   = 10 * time.Second
	readHeaderLimit = 5 * time.Second
)

type server struct {
	sink forward.Sink
	log  *slog.Logger
}

type ingestResponse struct {
	Source     string   `json:"source"`
	Received   int      `json:"received"`
	Normalised int      `json:"normalised"`
	Rejected   int      `json:"rejected"`
	Errors     []string `json:"errors,omitempty"`
}

func (s *server) handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	source := normalise.Source(strings.TrimPrefix(r.URL.Path, "/ingest/"))
	if source == "" {
		http.Error(w, "missing source in path: POST /ingest/{source}", http.StatusBadRequest)
		return
	}
	if !normalise.Supports(source) {
		http.Error(w, fmt.Sprintf("unknown source %q; known sources: %v",
			source, normalise.RegisteredSources()), http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var docs []map[string]any
	if err := json.NewDecoder(r.Body).Decode(&docs); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "batch too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, fmt.Sprintf("invalid JSON body: %v", err), http.StatusBadRequest)
		return
	}

	events, parseErrs := normalise.Batch(source, docs)

	if err := s.sink.Send(r.Context(), events); err != nil {
		s.log.Error("forward failed", "source", source, "events", len(events), "err", err)
		http.Error(w, "downstream unavailable", http.StatusBadGateway)
		return
	}

	resp := ingestResponse{
		Source:     string(source),
		Received:   len(docs),
		Normalised: len(events),
		Rejected:   len(parseErrs),
	}
	for _, err := range parseErrs {
		resp.Errors = append(resp.Errors, err.Error())
	}

	s.log.Info("ingested", "source", source, "received", resp.Received,
		"normalised", resp.Normalised, "rejected", resp.Rejected)

	w.Header().Set("Content-Type", "application/json")
	// Partial success is still success: the good documents were forwarded, and
	// the response names the rejected ones so the producer can fix them.
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":  "ok",
		"sources": normalise.RegisteredSources(),
	})
}

func newMux(s *server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/ingest/", s.handleIngest)
	mux.HandleFunc("/healthz", s.handleHealth)
	return mux
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	var sink forward.Sink
	if endpoint := os.Getenv("ALERTSMITH_ENDPOINT"); endpoint != "" {
		sink = forward.NewHTTPSink(endpoint)
		log.Info("forwarding enabled", "endpoint", endpoint)
	} else {
		sink = &forward.DiscardSink{}
		log.Warn("ALERTSMITH_ENDPOINT unset — normalising and discarding")
	}

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           newMux(&server{sink: sink, log: log}),
		ReadHeaderTimeout: readHeaderLimit,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	go func() {
		log.Info("listening", "port", port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("graceful shutdown failed", "err", err)
	}
}
