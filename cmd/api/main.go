// package main starts the Cerberus api services
package main

import (
	"context"
	"errors"
	"github.com/Monster-yk/cerberus/internal/config"
	"github.com/Monster-yk/cerberus/internal/httpx"
	"github.com/go-chi/chi/v5"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	logger := log.New(os.Stdout, "", log.LstdFlags)
	r := chi.NewRouter()

	r.Use(httpx.RequestID)
	r.Use(httpx.RequestLogger(logger))
	r.Use(httpx.Recoverer(logger))

	r.Route("/v1", func(r chi.Router) {
		r.Get("/repositories", listRepositories)
		r.Post("/repositories", createRepository)
		r.Route("/repositories/{id}", func(r chi.Router) {
			r.Get("/", getRepository)
		})
	})

	// Load the configuration from environment variables
	cfg, err := config.Load()
	if err != nil {
		logger.Fatal(err)
	}

	// Create a new HTTP server with the router and timeouts
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           r,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Create a context that is canceled when an interrupt signal is received
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	errCh := make(chan error, 1)
	// Start the server in a separate goroutine
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("server stopped unexpectedly: %v", err)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Printf("graceful shutdown failed: %v", err)
		}

		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("server stopped unexpectedly: %v", err)
		}
	}
}

func listRepositories(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, []string{})
}

func getRepository(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"id": id})
}

func createRepository(w http.ResponseWriter, r *http.Request) {
	var input httpx.CreateRepoRequest

	fieldErrors := httpx.DecodeJSONWithValidation(w, r, &input)
	if len(fieldErrors) > 0 {
		httpx.BadRequest(
			w,
			r,
			"One or more fields failed validation",
			fieldErrors,
		)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, input)
}
