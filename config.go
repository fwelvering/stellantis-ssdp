package ssdp

import (
	"errors"
	"net/http"
	"time"
)

const (
	jsonContent    = "application/json"
	formContent    = "application/x-www-form-urlencoded"
	defaultTimeout = 10 * time.Second
)

// ErrMissingCredentials indicates that a login is needed but user or password are missing
var ErrMissingCredentials = errors.New("missing credentials")

// Logger receives debug output. Secrets are never passed to it.
type Logger interface {
	Debugf(format string, args ...any)
}

// Store persists the state of an account. The state holds tokens that the servers rotate with
// every renewal, so Save has to write durably before it returns.
type Store interface {
	// Load reads the value of the key. An unknown key is not an error and leaves v untouched.
	Load(key string, v any) error
	Save(key string, v any) error
}

// Config is what the library takes from its host
type Config struct {
	// Client sends the requests. Use it to trace or proxy them. The library copies it before changing
	// cookie jar or redirect handling. Requests to the token endpoints and the one-time password grant
	// do not use it, so their secrets never end up in a trace. Nil uses a plain client.
	Client *http.Client

	// Store keeps tokens and the soft token across restarts. Nil keeps them in memory only,
	// which means a new SMS code after every restart.
	Store Store

	// Log receives debug output. Nil discards it.
	Log Logger

	// Redact is called once per component and returns a function that is called with the secrets in use,
	// to keep them out of logs. Nil disables redaction.
	Redact func() func(secrets ...string)
}

func (c Config) client() *http.Client {
	if c.Client == nil {
		return &http.Client{Timeout: defaultTimeout}
	}

	cc := *c.Client
	return &cc
}

func (c Config) logger() Logger {
	if c.Log == nil {
		return nopLogger{}
	}
	return c.Log
}

func (c Config) redactor() func(...string) {
	if c.Redact == nil {
		return func(...string) {}
	}
	return c.Redact()
}

func (c Config) load(key string, v any) {
	if c.Store != nil {
		_ = c.Store.Load(key, v)
	}
}

func (c Config) save(key string, v any) error {
	if c.Store == nil {
		return nil
	}
	return c.Store.Save(key, v)
}

type nopLogger struct{}

func (nopLogger) Debugf(string, ...any) {}
