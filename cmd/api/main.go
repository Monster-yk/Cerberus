// package main starts the Cerberus api services
package main

import (
	"github.com/go-chi/chi/v5"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/Monster-yk/cerberus/internal/httpx"
)

func main() {
	logger := log.New(os.Stdout, "", log.LstdFlags)
	r := chi.NewRouter()

	r.Use(httpx.RequestLogger(logger))
	r.Use(httpx.Recoverer(logger))
	r.Use(httpx.RequestID)

	r.Route("/v1", func(r chi.Router) {
		r.Get("/repositories", listRepositories)
		r.Route("/repositories/{id}", func(r chi.Router) {
			r.Get("/", getRepository)
		})
	})

	// Create a new HTTP server with the router and timeouts
	srv := &http.Server{
		Addr:         ":8080",
		Handler:      r,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	if err := srv.ListenAndServe(); err != nil {
		panic(err)
	}
}

func listRepositories(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, []string{})
}

func getRepository(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"id": id})
}
