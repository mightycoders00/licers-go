package licers

// 2026-12-23 SDK audit: a seat's time comes from the server's signed clock,
// Active() answers from the start, and copies spending offline credits at once
// are all counted.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func seatServer(t *testing.T, shift time.Duration, ttl time.Duration) (*httptest.Server, string) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(r.URL.Path, "/lease") {
			_, _ = w.Write([]byte(`{"released":true}`))
			return
		}
		issued := time.Now().Add(shift).Unix()
		exp := time.Unix(issued, 0).Add(ttl).UTC().Format("2006-01-02T15:04:05.000Z")
		msg := strings.Join([]string{"pylicense.lease.v1", "prod_A", fmt.Sprint(b["hwid"]), "L1", exp, fmt.Sprint(b["nonce"]), "1", "4", fmt.Sprint(issued)}, "|")
		out, _ := json.Marshal(map[string]any{"lease_id": "L1", "product_id": "prod_A", "expires_at": exp, "interval": 30,
			"seats": map[string]any{"used": 1, "max": 4}, "nonce": b["nonce"], "issued_at": issued,
			"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))})
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv, base64.StdEncoding.EncodeToString(pub)
}

func TestSeatTimeIgnoresTheComputerClock(t *testing.T) {
	for _, shift := range []time.Duration{time.Hour, -time.Hour} {
		srv, pk := seatServer(t, shift, 150*time.Second)
		c, err := New(pk, &Options{APIURL: srv.URL, HWID: "h1"})
		if err != nil {
			t.Fatal(err)
		}
		s, err := c.StartSession(ctx, "K", nil)
		if err != nil {
			t.Fatalf("clock %v: %v", shift, err)
		}
		if !s.Active() {
			t.Fatalf("clock %v: the seat was lost at once", shift)
		}
		s.mu.Lock()
		left := time.Until(s.deadline) - sessionGrace
		s.mu.Unlock()
		if left < 148*time.Second || left > 151*time.Second {
			t.Fatalf("clock %v: %v left instead of 150 s", shift, left)
		}
		s.Stop()
	}
}

func TestActiveFalseRightAfterStartWhenTheSeatHasEnded(t *testing.T) {
	// Signed to end 40 s before its issued_at: past the 30 s grace already.
	srv, pk := seatServer(t, 0, -40*time.Second)
	c, _ := New(pk, &Options{APIURL: srv.URL, HWID: "h1"})
	for i := 0; i < 50; i++ {
		s, err := c.StartSession(ctx, "K", nil)
		if err != nil {
			t.Fatal(err)
		}
		if s.Active() {
			t.Fatal("Active() was true right after StartSession for a seat already ended")
		}
		s.Stop()
	}
}

func TestOfflineCreditsCountedWith8CopiesAtOnce(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pk := base64.StdEncoding.EncodeToString(pub)
	dir := t.TempDir()
	now := time.Now().Unix()
	b, _ := json.Marshal(map[string]any{"v": 2, "license_id": "L1", "product_id": "prod_A", "hwid": "h1", "issued_at": now - 60, "expires_at": now + 86400,
		"grant_id": "g1", "renewable": true, "key_expires_at": nil, "credits": 400, "features": map[string]any{}})
	pb := base64.StdEncoding.EncodeToString(b)
	save := filepath.Join(dir, "app.lic")
	_ = os.WriteFile(save, []byte(pb+"."+base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(pb)))), 0o600)
	o := &OfflineOptions{HWID: "h1", ProductID: "prod_A", StateDir: dir}
	var wg sync.WaitGroup
	errs := make(chan error, 400)
	for p := 0; p < 8; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if _, err := UseOfflineCredits(pk, save, 1, o); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	got, err := UseOfflineCredits(pk, save, 0, o)
	if err != nil || got.Used != 400 {
		t.Fatalf("400 spent, %+v counted (%v)", got, err)
	}
}

// Licers is always reached over https; any other address is kept.
func TestSafeAPI(t *testing.T) {
	for _, c := range [][2]string{{"http://licers.com", "https://licers.com"}, {"HTTP://Licers.com:80/x", "https://licers.com/x"}, {"http://app.licers.com", "https://app.licers.com"}, {"http://notlicers.com", "http://notlicers.com"}, {"http://licers.com.evil.test", "http://licers.com.evil.test"}, {"http://127.0.0.1:9012", "http://127.0.0.1:9012"}, {"http://licenses.corp:7400/p", "http://licenses.corp:7400/p"}} {
		if got := safeAPI(c[0], false); got != c[1] {
			t.Errorf("%s: %s, want %s", c[0], got, c[1])
		}
	}
}
