package ssdp

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
)

// API is the client of the SSDP gateway
type API struct {
	client   *http.Client
	plain    *http.Client // without the account token, for remote commands
	identity *Identity
}

func gatewayHeaders(access, uid, tokenType string) map[string]string {
	return map[string]string{
		"Authorization":       "Bearer " + access,
		"user-id":             uid,
		"token-type":          tokenType,
		"token-subtype":       "SSDP",
		"x-introspect-realm":  realm,
		"X-IBM-Client-Id":     gatewayID,
		"X-IBM-Client-Secret": gatewaySecret,
		"Accept":              jsonContent,
	}
}

// NewAPI creates the gateway client
func NewAPI(cfg Config, identity *Identity) *API {
	v := &API{
		client:   cfg.client(),
		plain:    cfg.client(),
		identity: identity,
	}

	base := transportOf(v.client)

	v.client.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		token, err := identity.Token()
		if err != nil {
			return nil, err
		}

		uid, err := token.UserID()
		if err != nil {
			return nil, err
		}

		req = req.Clone(req.Context())
		for key, value := range gatewayHeaders(token.Access, uid, "CVSToken") {
			req.Header.Set(key, value)
		}

		return base.RoundTrip(req)
	})

	return v
}

// get requests the url with the account token
func (v *API) get(uri string, res any) error {
	req, err := newRequest(http.MethodGet, uri, nil, map[string]string{"Accept": jsonContent})
	if err != nil {
		return err
	}

	return doJSON(v.client, req, res)
}

// getJSON requests the url. A rejected token is renewed once.
func (v *API) getJSON(uri string, res any) error {
	// the token the request is made with, unless another request renews it in between
	used, _ := v.identity.Token()

	err := v.get(uri, res)

	if se, ok := errors.AsType[*StatusError](err); ok && se.HasStatus(http.StatusUnauthorized) {
		v.identity.Invalidate(used.Access)
		err = v.get(uri, res)
	}

	return err
}

// Vehicles returns the VINs of the account
func (v *API) Vehicles() ([]string, error) {
	var res struct {
		Embedded struct {
			Vehicles []struct {
				VIN string
			}
		} `json:"_embedded"`
	}

	if err := v.getJSON(BaseURL+"/accounts/vehicles", &res); err != nil {
		return nil, err
	}

	vins := make([]string, 0, len(res.Embedded.Vehicles))
	for _, vv := range res.Embedded.Vehicles {
		if vv.VIN != "" {
			vins = append(vins, vv.VIN)
		}
	}

	return vins, nil
}

// Telemetry returns the latest telemetry of the vehicle
func (v *API) Telemetry(vin string) (Telemetry, error) {
	var res Telemetry
	err := v.getJSON(fmt.Sprintf("%s/accounts/vehicles/%s/telemetries/latest", BaseURL, vin), &res)
	return res, err
}

// RemoteChannel returns the id of the running remote channel of the vehicle
func (v *API) RemoteChannel(vin string) (string, error) {
	var res struct {
		Embedded struct {
			Channels []struct {
				ID        string
				Status    string
				Subscribe struct {
					Label string
					Type  []string
				}
			}
		} `json:"_embedded"`
	}

	if err := v.getJSON(BaseURL+"/accounts/channels", &res); err != nil {
		return "", err
	}

	label := "pims_channel_SSDP_" + vin

	var found string
	for _, c := range res.Embedded.Channels {
		if c.Subscribe.Label != label || !slices.Contains(c.Subscribe.Type, "Remote") || c.ID == "" {
			continue
		}

		if c.Status == "Running" {
			return c.ID, nil
		}

		if found == "" {
			found = c.ID
		}
	}

	if found == "" {
		return "", fmt.Errorf("no remote channel for %s", vin)
	}

	return found, nil
}

func (v *API) remoteRequest(method, uri string, token Token, body any, res any) error {
	uid, err := v.identity.userID()
	if err != nil {
		return err
	}

	var req *http.Request
	if body != nil {
		var r io.Reader
		if r, err = jsonBody(body); err != nil {
			return err
		}
		req, err = newRequest(method, uri, r, map[string]string{"Content-Type": jsonContent})
	} else {
		req, err = newRequest(method, uri, nil)
	}
	if err != nil {
		return err
	}

	for key, value := range gatewayHeaders(token.Access, uid, "RCZToken") {
		req.Header.Set(key, value)
	}

	if method == http.MethodGet {
		req.Header.Set("Accept", "application/hal+json")
	}

	return doJSON(v.plain, req, res)
}

// SendRemote sends a remote command and returns its id
func (v *API) SendRemote(vin, channel string, token Token, body any) (string, error) {
	var res struct {
		RemoteActionID string `json:"remoteActionId"`
	}

	uri := fmt.Sprintf("%s/accounts/vehicles/%s/channels/%s/remotes", BaseURL, vin, channel)
	if err := v.remoteRequest(http.MethodPost, uri, token, body, &res); err != nil {
		return "", err
	}

	if res.RemoteActionID == "" {
		return "", errors.New("remote command not accepted")
	}

	return res.RemoteActionID, nil
}

// RemoteResult is the status of a remote command
type RemoteResult struct {
	Status       string
	FailureCause string
}

// RemoteResult returns the status of a remote command
func (v *API) RemoteResult(vin, channel, id string, token Token) (RemoteResult, error) {
	var res RemoteResult

	uri := fmt.Sprintf("%s/accounts/vehicles/%s/channels/%s/remotes/%s", BaseURL, vin, channel, id)
	err := v.remoteRequest(http.MethodGet, uri, token, nil, &res)

	return res, err
}
