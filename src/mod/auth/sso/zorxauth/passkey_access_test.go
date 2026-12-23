package zorxauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// softPasskeyLogin runs a complete passkey login with a software authenticator. host is the Host
// header the caller sends, redirect the site it asks to be sent to
func softPasskeyLogin(t *testing.T, gs *GatewayServer, key *ecdsa.PrivateKey, host, redirect string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"redirect": {redirect}}
	req := httptest.NewRequest(http.MethodPost, "/passkey/auth/begin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = host
	rec := httptest.NewRecorder()
	gs.handlePasskeyAuthBegin(rec, req)
	var begin struct {
		Token   string `json:"token"`
		Options struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
				RPID      string `json:"rpId"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil || begin.Token == "" {
		t.Fatalf("begin: %s", rec.Body.String())
	}

	b64 := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": begin.Options.PublicKey.Challenge, "origin": "http://" + host})
	rpHash := sha256.Sum256([]byte(begin.Options.PublicKey.RPID))
	authData := append(rpHash[:], 0x05, 0, 0, 0, 1) //user present and verified, counter 1
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64([]byte("cred-1")), "rawId": b64([]byte("cred-1")), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64(client), "authenticatorData": b64(authData),
			"signature": b64(signature), "userHandle": b64([]byte("alice-id"))},
	})
	req = httptest.NewRequest(http.MethodPost, "/passkey/auth/complete?token="+begin.Token, strings.NewReader(string(body)))
	req.Host = host
	rec = httptest.NewRecorder()
	gs.handlePasskeyAuthComplete(rec, req)
	return rec
}

func TestPasskeyLoginAppliesAllowedHostsWhateverTheHostHeaderSays(t *testing.T) {
	ar, gs := newTestGateway(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	//COSE EC2 key, ES256
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	cose = append(cose, key.PublicKey.X.FillBytes(make([]byte, 32))...)
	cose = append(cose, 0x22, 0x58, 0x20)
	cose = append(cose, key.PublicKey.Y.FillBytes(make([]byte, 32))...)
	user := &User{ID: "alice-id", Username: "alice", AllowedHosts: []string{"mine.example.com"},
		PasskeyCredentials: []PasskeyCredential{{ID: []byte("cred-1"), PublicKey: cose}}}
	if err := ar.Database.Write(DB_USERS_TABLE, ar.userDbKey("alice"), user); err != nil {
		t.Fatal(err)
	}

	if rec := softPasskeyLogin(t, gs, key, "mine.example.com", "https://mine.example.com/"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sessionId") {
		t.Fatalf("an allowed host must work: %d %s", rec.Code, rec.Body.String())
	}
	rec := softPasskeyLogin(t, gs, key, "app.example.com", "https://app.example.com/")
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "sessionId") {
		t.Fatalf("a host the user is not allowed on: %d %s", rec.Code, rec.Body.String())
	}
}
