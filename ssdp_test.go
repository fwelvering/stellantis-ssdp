package ssdp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenUserID(t *testing.T) {
	jwt := func(claims string) string {
		return "x." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".y"
	}

	uid, err := Token{ID: jwt(`{"sub": "account-1"}`)}.UserID()
	require.NoError(t, err)
	assert.Equal(t, "account-1", uid)

	for _, id := range []string{"", "x", jwt(`{}`), jwt(`not json`)} {
		_, err := Token{ID: id}.UserID()
		assert.Error(t, err, id)
	}
}

func TestTokenResponse(t *testing.T) {
	previous := Token{Refresh: "refresh", ID: "id"}

	token, err := tokenResponse{AccessToken: "access", ExpiresIn: 3599}.token(previous)
	require.NoError(t, err)
	assert.Equal(t, "refresh", token.Refresh, "kept if the response has none")
	assert.Equal(t, "id", token.ID)
	assert.True(t, token.Valid())
	assert.WithinDuration(t, time.Now().Add(3599*time.Second), token.Expiry, time.Minute)

	_, err = tokenResponse{}.token(previous)
	assert.Error(t, err)

	assert.False(t, Token{Access: "access", Expiry: time.Now().Add(time.Minute)}.Valid(), "renewed shortly before it expires")
}

func TestBrands(t *testing.T) {
	b, err := LookupBrand("Jeep")
	require.NoError(t, err)
	assert.Equal(t, "sp4je://oauth2redirect/", b.redirectURI())
	assert.Equal(t, "https://jeep.identity.stellantis.com/", b.loginPage())

	_, err = LookupBrand("tesla")
	assert.Error(t, err)
}

func TestUrlEncodeValue(t *testing.T) {
	assert.Equal(t, "aZ09", urlEncodeValue("aZ09"))
	assert.Equal(t, "a+b%2fc%3a%5f", urlEncodeValue("a b/c:_"))
}

func TestFormatOTP(t *testing.T) {
	for _, tc := range []struct {
		v      uint64
		format string
		want   string
	}{
		{0, "8LC", "aaaaaaaa"},
		{1, "8LC", "baaaaaaa"},
		{36, "8LC", "abaaaaaa"},
		{35, "8LC", "9aaaaaaa"},
		{12345, "8C", "00012345"},
		{0x7FFFFF + 1 + 7, "8C", "00000007"},
	} {
		got, err := formatOTP(tc.v, tc.format)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, "%d %s", tc.v, tc.format)
	}

	_, err := formatOTP(1, "6C")
	assert.Error(t, err)
}

func TestSha256Int38(t *testing.T) {
	for _, s := range []string{"", "abc", "k1:42:secret"} {
		d := sha256.Sum256([]byte(s))
		v := binary.BigEndian.Uint64(d[:8])
		want := (((v >> 32) & 0xFFFFFFF) << 10) | (v & 0x3FF)

		assert.Equal(t, want, sha256Int38(s), s)
		assert.Less(t, sha256Int38(s), uint64(1)<<38)
	}
}

func TestAES(t *testing.T) {
	key := "000102030405060708090a0b0c0d0e0f"
	data := "00112233445566778899aabbccddeeff"

	enc, err := aesEncryptHex(data, key)
	require.NoError(t, err)
	assert.NotEqual(t, data, enc)

	dec, err := aesDecryptHex128(enc, key)
	require.NoError(t, err)
	assert.Equal(t, data, dec)

	two, err := aesEncryptHex(data+data, key)
	require.NoError(t, err)
	dec, err = aesDecryptHex128(two, key)
	require.NoError(t, err)
	assert.Equal(t, data, dec, "only the first block")

	_, err = aesEncryptHex("00", key)
	assert.Error(t, err)
}

// rsaKey creates a key with the protocol's exponent 17
func rsaKey(t *testing.T) (n, d *big.Int, size int) {
	t.Helper()

	for {
		p, err := rand.Prime(rand.Reader, 1024)
		require.NoError(t, err)
		q, err := rand.Prime(rand.Reader, 1024)
		require.NoError(t, err)

		phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
		d = new(big.Int).ModInverse(big.NewInt(rsaExponent), phi)
		if d == nil {
			continue
		}

		n = new(big.Int).Mul(p, q)
		return n, d, (n.BitLen() + 7) / 8
	}
}

func TestOAEPDecodePublic(t *testing.T) {
	n, d, k := rsaKey(t)
	modulus := n.Text(16)

	// the server pads and "encrypts" with its private key
	encode := func(data []byte) string {
		chunk := k - 2*hashLen - 2

		var out []byte
		for i := 0; i < len(data); i += chunk {
			seed := make([]byte, hashLen)
			_, err := rand.Read(seed)
			require.NoError(t, err)

			em := new(big.Int).SetBytes(oaepPad(data[i:min(i+chunk, len(data))], seed, k))
			out = append(out, em.Exp(em, d, n).FillBytes(make([]byte, k))...)
		}

		return hex.EncodeToString(out)
	}

	for _, size := range []int{1, 16, 300} {
		data := make([]byte, size)
		_, err := rand.Read(data)
		require.NoError(t, err)

		got, err := oaepDecodePublic(encode(data), modulus)
		require.NoError(t, err)
		assert.Equal(t, hex.EncodeToString(data), got, "%d bytes", size)
	}

	_, err := oaepDecodePublic("00", modulus)
	assert.Error(t, err)

	// a block that does not decode is refused
	_, err = oaepDecodePublic(hex.EncodeToString(make([]byte, k)), modulus)
	assert.Error(t, err)

	// a modulus from the server that is too small is refused instead of cutting the block
	assert.NotPanics(t, func() {
		_, err = oaepDecodePublic("0000", "c5")
	})
	assert.Error(t, err)
}

func TestInvalidateKeepsRenewedToken(t *testing.T) {
	fresh := Token{Access: "new", Refresh: "refresh", Expiry: time.Now().Add(time.Hour)}

	i := &Identity{token: fresh}
	r := &Remote{state: remoteState{Token: fresh}}

	// a late rejection of the replaced token does not expire the renewed one
	i.Invalidate("old")
	r.invalidate("old")
	assert.True(t, i.token.Valid())
	assert.True(t, r.state.Token.Valid())

	i.Invalidate("new")
	r.invalidate("new")
	assert.False(t, i.token.Valid())
	assert.False(t, r.state.Token.Valid())
	assert.Equal(t, "refresh", r.state.Token.Refresh)
}

func TestIdentityCredentials(t *testing.T) {
	i := &Identity{user: "user", password: "old", failure: ErrLogin, failedAt: time.Now()}

	// the backoff stays for unchanged credentials
	i.setCredentials("user", "old")
	assert.Error(t, i.failure)

	// changed credentials may log in again right away
	i.setCredentials("user", "new")
	assert.NoError(t, i.failure)
	assert.Equal(t, "new", i.password)
}

func TestRemotePinChanged(t *testing.T) {
	soft := SoftTokenState{DeviceID: "device", HostID: "_", Alea: "alea"}
	r := &Remote{pin: "1234", state: remoteState{Soft: soft}}

	// unknown until the soft token was activated through evcc
	assert.False(t, r.pinChanged())

	r.state.PinHash = pinHash("1234", soft)
	assert.False(t, r.pinChanged())

	r.pin = "4321"
	assert.True(t, r.pinChanged())
}

func TestUsableServer(t *testing.T) {
	for server, usable := range map[string]bool{
		"https://otp.mpsa.com":          true,
		"https://OTP2.mpsa.com/path":    true,
		"https://mpsa.com":              true,
		"http://otp.mpsa.com":           false,
		"https://evil.example":          false,
		"https://mpsa.com.evil.example": false,
		"https://evilmpsa.com":          false,
		"https://user@otp.mpsa.com":     false,
		"https://otp.mpsa.com?x=1":      false,
		"":                              false,
	} {
		assert.Equal(t, usable, usableServer(server), server)
	}
}

func TestOAEPEncryptRoundTrip(t *testing.T) {
	// what the client encrypts with the public key can only be read with the private key
	n, d, k := rsaKey(t)

	enc, err := oaepEncrypt([]byte("2580"), n.Text(16))
	require.NoError(t, err)

	raw, err := hex.DecodeString(enc)
	require.NoError(t, err)
	require.Len(t, raw, k)

	c := new(big.Int).SetBytes(raw)
	em := c.Exp(c, d, n).FillBytes(make([]byte, k))

	maskedSeed, maskedDB := em[1:1+hashLen], em[1+hashLen:]
	seed := xorBytes(maskedSeed, mgf1(maskedDB, hashLen))
	db := xorBytes(maskedDB, mgf1(seed, k-hashLen-1))

	assert.Equal(t, lhash[:], db[:hashLen])
	assert.Equal(t, []byte("2580"), db[len(db)-4:])
}

func TestParseResponse(t *testing.T) {
	r, err := parseResponse([]byte(`<ActionSetup><err>OK</err><challenge>abc</challenge><s_id>1</s_id><s_id>2</s_id></ActionSetup>`), "ActionSetup")
	require.NoError(t, err)
	assert.Equal(t, "OK", r.first("err"))
	assert.Equal(t, []string{"1", "2"}, r["s_id"])

	// wrapped in another element
	r, err = parseResponse([]byte(`<root><ActionFinalize><err>NOK:CODE</err></ActionFinalize></root>`), "ActionFinalize")
	require.NoError(t, err)
	assert.Equal(t, "NOK:CODE", r.first("err"))

	// a declared character set is not an obstacle
	r, err = parseResponse([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><ActionSetup><err>OK</err></ActionSetup>`), "ActionSetup")
	require.NoError(t, err)
	assert.Equal(t, "OK", r.first("err"))

	_, err = parseResponse([]byte(`not xml`), "ActionSetup")
	assert.ErrorContains(t, err, "not xml")
}

func TestSoftTokenSerial(t *testing.T) {
	st := SoftTokenState{DeviceID: "dev", HostID: "_", Alea: "alea"}
	assert.Equal(t, "dev/_/alea", st.serial())
	assert.Equal(t, sha256Hex("2580;dev/_/alea")[:32], st.kma("2580"))
	assert.False(t, st.Activated())

	st.ID, st.K1, st.Secrets = "id", "k1", map[string]string{"svc": "secret"}
	assert.True(t, st.Activated())
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSendRemoteContentType(t *testing.T) {
	id := "x." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub": "account-1"}`)) + ".y"

	var got *http.Request
	v := &API{
		identity: &Identity{token: Token{Access: "a", ID: id, Expiry: time.Now().Add(time.Hour)}},
		plain: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			got = r
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"remoteActionId": "1"}`)),
				Header:     http.Header{"Content-Type": {"application/json"}},
			}, nil
		})},
	}

	rid, err := v.SendRemote("vin", "channel", Token{Access: "r"}, map[string]string{"k": "v"})
	require.NoError(t, err)
	assert.Equal(t, "1", rid)
	assert.Equal(t, http.MethodPost, got.Method)
	assert.Equal(t, "application/json", got.Header.Get("Content-Type"))
}

func TestTransportErrorWithoutURL(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}

	req, err := http.NewRequest(http.MethodGet, "https://example.com/accounts/vehicles/VIN123/telemetries/latest?token=secret", nil)
	require.NoError(t, err)

	err = doJSON(client, req, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotContains(t, err.Error(), "VIN123")
	assert.NotContains(t, err.Error(), "secret")
}
