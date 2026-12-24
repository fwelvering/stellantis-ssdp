package ssdp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
)

// StatusError is the error of a response with an unexpected status code
type StatusError struct {
	code int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("unexpected status: %d", e.code)
}

// StatusCode returns the status code of the response
func (e *StatusError) StatusCode() int {
	return e.code
}

// HasStatus reports whether the status code is one of the given
func (e *StatusError) HasStatus(codes ...int) bool {
	return slices.Contains(codes, e.code)
}

// quietClient is a client that is never traced. The token endpoints answer with tokens before they could
// be registered for redaction, and the grant requests carry one-time passwords.
func quietClient() *http.Client {
	return &http.Client{
		Timeout: defaultTimeout,
		// codes and credentials must not follow a redirect
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func newRequest(method, uri string, body io.Reader, headers ...map[string]string) (*http.Request, error) {
	req, err := http.NewRequest(method, uri, body)
	if err != nil {
		return nil, err
	}

	for _, h := range headers {
		for k, v := range h {
			req.Header.Set(k, v)
		}
	}

	return req, nil
}

func jsonBody(v any) (io.Reader, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}

	return bytes.NewReader(b), nil
}

// send runs the request and drops the url from transport errors, it carries the vin, account ids and tokens
func send(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)

	var ue *url.Error
	if errors.As(err, &ue) {
		err = fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}

	return resp, err
}

// doJSON sends the request and decodes the JSON response. Other than 2xx is a StatusError.
func doJSON(client *http.Client, req *http.Request, res any) error {
	resp, err := send(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &StatusError{code: resp.StatusCode}
	}

	if res == nil || len(bytes.TrimSpace(b)) == 0 {
		return nil
	}

	return json.Unmarshal(b, res)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func transportOf(c *http.Client) http.RoundTripper {
	if c.Transport != nil {
		return c.Transport
	}
	return http.DefaultTransport
}
