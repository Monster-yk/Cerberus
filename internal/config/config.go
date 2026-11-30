// Package config provides functionality to load and manage application configuration.
package config

import (
	"errors"
	"os"
)

// Config holds the configuration values for the application.
type Config struct {
	HTTPAddr    string
	DatabaseURL string
	LogLevel    string
}

// Load loads the configuration from environment variables.
func Load() (Config, error) {
	c := Config{
		HTTPAddr:    os.Getenv("HTTP_ADDR"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
		LogLevel:    os.Getenv("LOG_LEVEL"),
	}

	if c.HTTPAddr == "" {
		c.HTTPAddr = ":8080"
	}

	if c.LogLevel == "" {
		c.LogLevel = "info"
	}

	var errs []error

	if c.DatabaseURL == "" {
		errs = append(
			errs,
			errors.New("DATABASE_URL is required"),
		)
	}

	return c, errors.Join(errs...)
}
