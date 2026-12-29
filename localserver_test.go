package licers

// Local license server answers and sign-in, against the shared stand-in
// (../testkit/fake-license-server.mjs), which signs with the key of the shared
// vectors (../server/testdata/vectors.json) and plays Licers' sign-in endpoints.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	lsOnce             sync.Once
	lsBase, accountPub string
	lsCmd              *exec.Cmd
)

func lsClient(t *testing.T, mode, product string) *Client {
	t.Helper()
	lsOnce.Do(func() {
		lsCmd = exec.Command("node", filepath.Join("..", "testkit", "fake-license-server.mjs"))
		stdin, _ := lsCmd.StdinPipe()
		_ = stdin // the stand-in exits when the test binary does
		out, _ := lsCmd.StdoutPipe()
		if err := lsCmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(out).ReadString('\n')
		lsBase = "http://127.0.0.1:" + strings.TrimSpace(strings.TrimPrefix(line, "PORT "))
		raw, err := os.ReadFile(filepath.Join("..", "server", "testdata", "vectors.json"))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		_ = json.Unmarshal(raw, &v)
		accountPub = v["account_pub"].(string)
	})
	c, err := New(accountPub, &Options{APIURL: lsBase + "/m/" + mode, ProductID: product, HWID: "hw-1", LocalServer: !strings.HasPrefix(mode, "cloud:")})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var bg = context.Background()

func TestLicenseServerValidate(t *testing.T) {
	r, err := lsClient(t, "ok", "prod-1").Validate(bg, "")
	if err != nil || !r.Valid {
		t.Fatalf("valid: %v %+v", err, r)
	}
	if !r.FeatureBool("pro") || r.Features["tier"] != "gold" || len(r.Features) != 2 {
		t.Fatalf("entitlements from the file: %v", r.Features)
	}
	if r.ExpiresAt != "2100-01-01T00:00:00.000Z" || r.Usage != nil || r.Notice != "" {
		t.Fatalf("end date from the file: %+v", r)
	}
	r, _ = lsClient(t, "richer", "prod-1").Validate(bg, "")
	if r.Features["tier"] != "gold" || r.Features["admin"] != nil {
		t.Fatalf("extra entitlements must count for nothing: %v", r.Features)
	}
}

func TestLicenseServerRefusals(t *testing.T) {
	for _, mode := range []string{"forged", "wrongacct"} {
		if _, err := lsClient(t, mode, "prod-1").Validate(bg, ""); !errors.Is(err, ErrSignature) {
			t.Fatalf("%s validate: %v", mode, err)
		}
		if _, err := lsClient(t, mode, "prod-1").Lease(bg, ""); !errors.Is(err, ErrSignature) {
			t.Fatalf("%s lease: %v", mode, err)
		}
		if st, _ := lsClient(t, mode, "prod-1").Heartbeat(bg, "L1"); st != Lost {
			t.Fatalf("%s heartbeat: %v", mode, st)
		}
	}
	r, err := lsClient(t, "expired", "prod-1").Validate(bg, "")
	if err != nil || r.Valid || !strings.Contains(r.Error, "ended") {
		t.Fatalf("ended file: %v %+v", err, r)
	}
	if _, err := lsClient(t, "expired", "prod-1").Lease(bg, ""); !errors.Is(err, ErrInvalidLicense) {
		t.Fatalf("ended file lease: %v", err)
	}
	if _, err := lsClient(t, "ok", "prod-2").Validate(bg, ""); !errors.Is(err, ErrProductMismatch) {
		t.Fatalf("product pin: %v", err)
	}
	if _, err := lsClient(t, "moreseats", "prod-1").Lease(bg, ""); !errors.Is(err, ErrSignature) {
		t.Fatalf("more seats than the file: %v", err)
	}
}

func TestLicenseServerSeat(t *testing.T) {
	c := lsClient(t, "ok", "prod-1")
	l, err := c.Lease(bg, "")
	if err != nil || l.SeatsMax != 3 {
		t.Fatalf("lease: %v %+v", err, l)
	}
	if st, _ := c.Heartbeat(bg, "L1"); st != Held {
		t.Fatalf("heartbeat: %v", st)
	}
	s, err := c.StartSession(bg, "", nil)
	if err != nil || !s.Active() {
		t.Fatalf("session: %v", err)
	}
	s.Stop()
}

// Without Options.LocalServer a license server's answer is refused; with it, a
// license server still can't vouch for credits, variables or updates.
func TestLicenseServerScope(t *testing.T) {
	lsClient(t, "ok", "prod-1") // start the stand-in
	c, err := New(accountPub, &Options{APIURL: lsBase + "/m/ok", ProductID: "prod-1", HWID: "hw-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Validate(bg, ""); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "not set up") {
		t.Fatalf("validate without LocalServer: %v", err)
	}
	if _, err := c.Lease(bg, ""); !errors.Is(err, ErrSignature) {
		t.Fatalf("lease without LocalServer: %v", err)
	}
	ls := lsClient(t, "ok", "prod-1")
	if _, err := ls.RecordUsage(bg, "", 1); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "cannot answer") {
		t.Fatalf("usage from a license server: %v", err)
	}
	if _, err := ls.GetVariables(bg, ""); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "cannot answer") {
		t.Fatalf("variables from a license server: %v", err)
	}
	if _, err := ls.CheckUpdate(bg, "", "1.0.0", "stable"); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "cannot answer") {
		t.Fatalf("update from a license server: %v", err)
	}
}

// A seat never outlives the license server's signed file.
func TestLicenseServerSeatEndsWithFile(t *testing.T) {
	c := lsClient(t, "shortfile", "prod-1")
	l, err := c.Lease(bg, "")
	if err != nil || l.NotAfter == "" {
		t.Fatalf("lease: %v %+v", err, l)
	}
	s, err := c.StartSession(bg, "", nil)
	if err != nil || !s.Active() {
		t.Fatalf("session: %v", err)
	}
	time.Sleep(2600 * time.Millisecond)
	if s.Active() {
		t.Fatal("the seat outlived the server file")
	}
	s.Stop()
}

func TestSignIn(t *testing.T) {
	c := lsClient(t, "ok", "prod-1")
	var code, url string
	token, err := c.SignIn(bg, func(s *SignIn) { code, url = s.Code, s.URL })
	if err != nil || code != "BCDF-GHJK" || !strings.HasSuffix(url, "/portal?code=BCDF-GHJK") || !strings.HasPrefix(token, "lst_") || len(token) != 47 {
		t.Fatalf("sign in: %v %q %q %q", err, code, url, token)
	}
	s, _ := c.StartSignIn(bg)
	if tok, err := s.Check(bg); err != nil || tok != token || s.Email != "buyer@x.example" {
		t.Fatalf("check: %v %q %q", err, tok, s.Email)
	}
	if err := c.SignOut(bg, token); err != nil {
		t.Fatal(err)
	}

	so := lsClient(t, "signedout", "prod-1")
	r, err := so.Validate(bg, token)
	if err != nil || r.Valid || !r.SignedOut {
		t.Fatalf("signed-out validate: %v %+v", err, r)
	}
	if _, err := so.Lease(bg, token); !errors.Is(err, ErrSignedOut) || !IsRefusal(err) {
		t.Fatalf("signed-out lease: %v", err)
	}
	if _, err := so.GetUsage(bg, token); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("signed-out usage: %v", err)
	}
	if _, err := so.GetVariables(bg, token); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("signed-out variables: %v", err)
	}
	if _, err := so.CheckUpdate(bg, token, "1.0.0", ""); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("signed-out update: %v", err)
	}

	if _, err := lsClient(t, "denied", "prod-1").SignIn(bg, func(*SignIn) {}); !errors.Is(err, ErrSignInDenied) {
		t.Fatalf("denied: %v", err)
	}
	if _, err := lsClient(t, "codegone", "prod-1").SignIn(bg, func(*SignIn) {}); !errors.Is(err, ErrSignInExpired) {
		t.Fatalf("code ran out: %v", err)
	}
	if tok, err := lsClient(t, "busy", "prod-1").SignIn(bg, func(*SignIn) {}); err != nil || tok != token {
		t.Fatalf("a busy server is left alone as long as it asked: %v", err)
	}
	var e *Error
	if _, err := lsClient(t, "signinoff", "prod-1").StartSignIn(bg); !errors.As(err, &e) || e.Kind != KindSignIn || e.Status != 403 {
		t.Fatalf("sign-in off: %v", err)
	}
	if _, err := lsClient(t, "ok", "").StartSignIn(bg); !errors.Is(err, ErrConfig) {
		t.Fatalf("needs a product: %v", err)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	s, _ = lsClient(t, "ok", "prod-1").StartSignIn(bg)
	if _, err := s.Wait(ctx); !errors.Is(err, ErrSignInExpired) {
		t.Fatalf("a cancelled wait stops: %v", err)
	}
}

// The license server's file renewed (or replaced by a shorter one) while a session runs:
// each heartbeat brings the file in use now, and its end counts.
func TestLicenseServerSessionFollowsTheFile(t *testing.T) {
	renewed, err := lsClient(t, "renewedfile", "prod-1").StartSession(bg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer renewed.Stop()
	cut, err := lsClient(t, "cutfile", "prod-1").StartSession(bg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cut.Stop()
	time.Sleep(5200 * time.Millisecond)
	if !renewed.Active() {
		t.Fatalf("ended with the old file: %s", renewed.LostReason())
	}
	if cut.Active() {
		t.Fatal("outlived the shorter file")
	}
}
