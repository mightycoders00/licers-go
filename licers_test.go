package licers

// Runs every client call against the shared fake server (../testkit), which
// signs with a real Ed25519 key and misbehaves on purpose.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	kitBase string
	kitPub  string
)

func TestMain(m *testing.M) {
	kit := filepath.Join("..", "testkit", "fake-server.mjs")
	// The shared fake server lives in the Licers monorepo, not in the public
	// licers-go repo. There, skip cleanly instead of failing on a missing file.
	if _, err := os.Stat(kit); err != nil {
		fmt.Println("skipping: the shared test server (../testkit) is not in this checkout")
		os.Exit(0)
	}
	cmd := exec.Command("node", kit)
	stdin, _ := cmd.StdinPipe() // the server exits when this closes
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		fmt.Println("node is required for these tests:", err)
		os.Exit(1)
	}
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	kitBase = "http://127.0.0.1:" + strings.TrimSpace(strings.TrimPrefix(line, "PORT "))
	kitPub = getJSON("/pub")["public_key"].(string)
	os.Unsetenv("LICERS_NO_NOTICE")
	// What the SDK remembers (device id, offline clock, returned files) stays
	// in a temporary folder, never in the profile of whoever runs the tests.
	state, err := os.MkdirTemp("", "licers-go-state-")
	if err != nil {
		panic(err)
	}
	os.Setenv("LICERS_HWID_DIR", state)
	code := m.Run()
	os.RemoveAll(state)
	stdin.Close()
	_ = cmd.Wait()
	os.Exit(code)
}

func getJSON(path string) map[string]any {
	resp, err := http.Get(kitBase + path)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	var v map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		panic(err)
	}
	return v
}

func client(t *testing.T, scenario string, opts ...func(*Options)) *Client {
	t.Helper()
	o := &Options{APIURL: kitBase + "/s/" + scenario, HWID: "hw-1"}
	for _, f := range opts {
		f(o)
	}
	c, err := New(kitPub, o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var ctx = context.Background()

func wantKind(t *testing.T, err error, target *Error, what string) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s: want %v, got %v (%T)", what, target.Kind, err, err)
	}
}

func TestEd25519VectorsFromNode(t *testing.T) {
	v := getJSON("/vectors")
	pk, _ := base64.StdEncoding.DecodeString(v["public_key"].(string))
	n := 0
	for _, x := range v["vectors"].([]any) {
		x := x.(map[string]any)
		msg, _ := base64.StdEncoding.DecodeString(x["msg"].(string))
		c := &Client{key: ed25519.PublicKey(pk)}
		ok := c.verify(string(msg), x["sig"])
		if ok != x["ok"].(bool) {
			t.Fatalf("vector %d (%v): got %v", n, x["note"], ok)
		}
		n++
	}
	if n < 150 {
		t.Fatalf("only %d vectors", n)
	}
}

func TestValidateSignedAndFeaturesFromSignedCopy(t *testing.T) {
	var notices []string
	c := client(t, "ok", func(o *Options) { o.OnNotice = func(s string) { notices = append(notices, s) } })
	r, err := c.Validate(ctx, "K")
	if err != nil || !r.Valid {
		t.Fatalf("validate: %v %+v", err, r)
	}
	if r.ProductID != "prod_A" || r.ExpiresAt != "" {
		t.Fatalf("product/expiry: %+v", r)
	}
	if !r.FeatureBool("pro") {
		t.Fatal("pro")
	}
	if n, ok := r.FeatureInt("seats"); !ok || n != 5 {
		t.Fatal("seats", n, ok)
	}
	if s, _ := r.FeatureString("name"); s != "Ünïcode ✓" {
		t.Fatalf("name %q", s)
	}
	if r.Feature("admin") != nil {
		t.Fatal("plaintext features were trusted")
	}
	u := r.Usage
	if u == nil || u.Used != 7 || *u.Limit != 10 || *u.Remaining() != 3 || u.Reset != "monthly" {
		t.Fatalf("usage %+v", u)
	}
	if r.Notice != "Please upgrade the Licers SDK" || len(notices) != 1 || notices[0] != r.Notice {
		t.Fatalf("notice %q %v", r.Notice, notices)
	}
	if _, err := c.Validate(ctx, "K"); err != nil || len(notices) != 1 {
		t.Fatal("notice must be delivered once per process")
	}
}

func TestValidateRefusesForgedUnsignedReplayed(t *testing.T) {
	for _, sc := range []string{"forged", "unsigned", "replay"} {
		r, err := client(t, sc).Validate(ctx, "K")
		wantKind(t, err, ErrSignature, sc)
		if r != nil {
			t.Fatal("result returned with an error")
		}
	}
}

func TestValidateDropsUnsignedExtras(t *testing.T) {
	r, err := client(t, "badextras").Validate(ctx, "K")
	if err != nil || !r.Valid || r.Usage != nil || r.Notice != "" {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestValidateProductPin(t *testing.T) {
	_, err := client(t, "prodB", func(o *Options) { o.ProductID = "prod_A" }).Validate(ctx, "K")
	wantKind(t, err, ErrProductMismatch, "pin")
	var le *Error
	if !errors.As(err, &le) || le.Expected != "prod_A" || le.Actual != "prod_B" || !IsRefusal(err) {
		t.Fatalf("mismatch details: %+v", le)
	}
	r, err := client(t, "prodB").Validate(ctx, "K")
	if err != nil || r.ProductID != "prod_B" {
		t.Fatal(err, r)
	}
}

func TestValidateTransportCases(t *testing.T) {
	r, err := client(t, "refuse").Validate(ctx, "K")
	if err != nil || r.Valid || r.Error != "License has expired" {
		t.Fatalf("refuse: %v %+v", err, r)
	}
	_, err = client(t, "down").Validate(ctx, "K")
	wantKind(t, err, ErrServer, "down")
	if le := err.(*Error); le.Status != 503 || !IsNetwork(err) {
		t.Fatalf("down: %+v", le)
	}
	_, err = client(t, "redirect").Validate(ctx, "K")
	wantKind(t, err, ErrProtocol, "redirect")
	if getJSON("/hits/evil")["hits"].(float64) != 0 {
		t.Fatal("redirect was followed")
	}
	_, err = client(t, "html").Validate(ctx, "K")
	wantKind(t, err, ErrProtocol, "html")
	// A 200 with no body is a cut-off answer, never "not valid".
	_, err = client(t, "empty200").Validate(ctx, "K")
	wantKind(t, err, ErrProtocol, "empty200")

	dead, _ := New(kitPub, &Options{APIURL: "http://127.0.0.1:9", Timeout: 2 * time.Second, HWID: "x"})
	_, err = dead.Validate(ctx, "K")
	wantKind(t, err, ErrNetwork, "offline")
	if !IsNetwork(err) || IsRefusal(err) || errors.Unwrap(err) == nil {
		t.Fatal("network helpers / wrapped cause")
	}
}

func TestCustomHTTPClientStillRefusesRedirects(t *testing.T) {
	hc := &http.Client{CheckRedirect: nil} // default policy would follow
	c := client(t, "redirect", func(o *Options) { o.HTTPClient = hc })
	before := getJSON("/hits/evil")["hits"].(float64)
	_, err := c.Validate(ctx, "K")
	wantKind(t, err, ErrProtocol, "redirect via custom client")
	if getJSON("/hits/evil")["hits"].(float64) != before || hc.CheckRedirect != nil {
		t.Fatal("custom client followed a redirect, or was modified")
	}
}

func TestContextCancel(t *testing.T) {
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err := client(t, "ok").Validate(cctx, "K")
	wantKind(t, err, ErrNetwork, "cancelled context")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cause should be context.Canceled: %v", err)
	}
}

func TestUsageOpID(t *testing.T) {
	if u, err := client(t, "dupop").RecordUsageOp(ctx, "K", 5, "export-0001"); err != nil || u.Spent != 0 || u.Used != 38 {
		t.Fatalf("a repeated op_id spends nothing: %+v %v", u, err)
	}
	if u, err := client(t, "ok").RecordUsageOp(ctx, "K", 5, "export-0001"); err != nil || u.Spent != 5 {
		t.Fatalf("a first op_id spends its amount: %+v %v", u, err)
	}
	if _, err := client(t, "needop").RecordUsageOp(ctx, "K", 1, "export-0001"); err != nil {
		t.Fatalf("op_id not sent: %v", err)
	}
	_, err := client(t, "needop").RecordUsageOp(ctx, "K", 1, "bad id")
	wantKind(t, err, ErrConfig, "malformed op_id")
}

func TestUsageCredits(t *testing.T) {
	u, err := client(t, "ok").RecordUsage(ctx, "K", 1)
	if err != nil || u.Used != 38 || *u.Limit != 100 || *u.Remaining() != 62 || u.Spent != 1 {
		t.Fatalf("%v %+v", err, u)
	}
	un, err := client(t, "unlimited").GetUsage(ctx, "K")
	if err != nil || un.Limit != nil || un.Remaining() != nil || un.Spent != 0 {
		t.Fatalf("unlimited %v %+v", err, un)
	}
	_, err = client(t, "forged").RecordUsage(ctx, "K", 1)
	wantKind(t, err, ErrSignature, "forged")
	_, err = client(t, "swap").RecordUsage(ctx, "K", 50)
	wantKind(t, err, ErrSignature, "swap")
	_, err = client(t, "exceeded").RecordUsage(ctx, "K", 1)
	wantKind(t, err, ErrUsageExceeded, "exceeded")
	if le := err.(*Error); le.Reported == nil || *le.Reported.Remaining() != 0 || le.Status != 403 {
		t.Fatalf("reported %+v", le.Reported)
	}
}

func TestRemoteVariables(t *testing.T) {
	v, err := client(t, "ok").GetVariables(ctx, "K")
	if err != nil || v["download_url"] != "https://good.example/app.zip" || v["motd"] != "Héllo — ✓ \"quoted\"\nline2" || len(v) != 2 {
		t.Fatalf("%v %v", err, v)
	}
	val, ok, err := client(t, "ok").GetVariable(ctx, "K", "missing")
	if err != nil || ok || val != "" {
		t.Fatal("missing variable")
	}
	// One could not be read: named, the others kept.
	u, err := client(t, "unreadable").ReadVariables(ctx, "K")
	if err != nil || len(u.Unreadable) != 1 || u.Unreadable[0] != "download_url" || len(u.Values) != 1 || u.Values["motd"] == "" {
		t.Fatalf("unreadable: %v %+v", err, u)
	}
	_, err = client(t, "forged").GetVariables(ctx, "K")
	wantKind(t, err, ErrSignature, "forged vars")
}

func TestFloatingSession(t *testing.T) {
	c := client(t, "ok")
	s, err := c.StartSession(ctx, "K", nil)
	if err != nil || !s.Active() || s.SeatsUsed != 1 || s.SeatsMax != 2 || s.LeaseID() != "L-1" {
		t.Fatalf("%v %+v", err, s)
	}
	if st, exp := c.Heartbeat(ctx, s.LeaseID()); st != Held || len(exp) != 24 {
		t.Fatal("heartbeat", st, exp)
	}
	s.Stop()
	s.Stop() // twice is fine
	if s.Active() {
		t.Fatal("still active")
	}
	wantKind(t, s.EnsureActive(), ErrSeatUnavailable, "after stop")
	_, err = client(t, "full").StartSession(ctx, "K", nil)
	wantKind(t, err, ErrSeatUnavailable, "full")
	// A checkout whose answer was lost is sent again with its own id; the next one has another.
	lc := client(t, "lostlease")
	if _, err := lc.Lease(ctx, "K"); err == nil {
		t.Fatal("lostlease: no error")
	}
	for _, what := range []string{"the same id", "a new id"} {
		if _, err := lc.Lease(ctx, "K"); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	for sc, want := range map[string]HeartbeatState{"forged": Lost, "gone": Lost, "down": Unconfirmed, "proxy403": Unconfirmed, "page403": Unconfirmed} {
		if st, _ := client(t, sc).Heartbeat(ctx, "L-1"); st != want {
			t.Fatalf("%s: got %v", sc, st)
		}
	}
}

// The 'gone' session's first heartbeat (about 30 s in) is refused: onLost must fire.
func TestSessionLostCallback(t *testing.T) {
	t.Parallel()
	got := make(chan string, 1)
	s, err := client(t, "gone").StartSession(ctx, "K", func(r string) { got <- r })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	select {
	case r := <-got:
		if r != "The license server ended this session." || s.Active() || s.LostReason() != r {
			t.Fatalf("lost: %q active=%v", r, s.Active())
		}
		wantKind(t, s.EnsureActive(), ErrSeatUnavailable, "lost seat")
	case <-time.After(45 * time.Second):
		t.Fatal("onLost never fired")
	}
}

func TestStopDuringHeartbeatWaitsForIt(t *testing.T) {
	// Stop right after start: no callback, no panic, returns promptly.
	var calls atomic.Int32
	s, err := client(t, "ok").StartSession(ctx, "K", func(string) { calls.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	s.Stop()
	if time.Since(start) > 3*time.Second || calls.Load() != 0 {
		t.Fatal("stop was slow or called onLost")
	}
}

func TestPlan(t *testing.T) {
	exp := time.Now().Add(60 * time.Second).UTC().Format("2006-01-02T15:04:05.000Z")
	d, iv := plan(exp, nil, 30*time.Second, time.Time{})
	// Interval: the smaller of the server's 30 s and half the time left (just under 30 s here).
	if iv > 30*time.Second || iv < 29*time.Second || time.Until(d) < 85*time.Second || time.Until(d) > 91*time.Second {
		t.Fatal(iv, time.Until(d))
	}
	_, iv = plan(time.Now().Add(10*time.Second).UTC().Format(time.RFC3339Nano), nil, 30*time.Second, time.Time{})
	if iv > 5*time.Second || iv < 4*time.Second {
		t.Fatal("short expiry must shorten the interval", iv)
	}
	prev := time.Now().Add(time.Hour)
	if d, iv := plan("garbage", nil, 1*time.Second, prev); !d.Equal(prev) || iv != minInterval {
		t.Fatal("unparseable expiry keeps the previous deadline, interval clamped")
	}
}

func TestUpdateCheck(t *testing.T) {
	u, err := client(t, "ok").CheckUpdate(ctx, "K", "1.0.0", "")
	if err != nil || !u.UpdateAvailable || u.Version != "2.0.0" || u.Size != 1234 || u.Channel != "stable" || u.DownloadURL != "https://x.example/dl" {
		t.Fatalf("%v %+v", err, u)
	}
	n, err := client(t, "none").CheckUpdate(ctx, "K", "2.0.0", "stable")
	if err != nil || n.UpdateAvailable || n.Version != "" || !n.UpdatesEnded || n.UpdatesUntil != "2026-01-31T00:00:00.000Z" || u.UpdatesEnded || u.UpdatesUntil != "" {
		t.Fatalf("none %v %+v", err, n)
	}
	_, err = client(t, "forged").CheckUpdate(ctx, "K", "1.0.0", "stable")
	wantKind(t, err, ErrSignature, "forged update")
	// v2: the file's SHA-256 is signed; VerifyDownload checks the file against it.
	if u.SHA256 != "96ce83d4c1d754b3b365f6f9198b9349895e763c5373db70e209ea57f1817948" {
		t.Fatalf("sha256 %q", u.SHA256)
	}
	f := filepath.Join(t.TempDir(), "app.zip")
	_ = os.WriteFile(f, []byte("licers release file\n"), 0o600)
	if err := VerifyDownload(u, f); err != nil {
		t.Fatalf("good file: %v", err)
	}
	_ = os.WriteFile(f, []byte("changed"), 0o600)
	wantKind(t, VerifyDownload(u, f), ErrSignature, "changed file")
	_, err = client(t, "forgedsha").CheckUpdate(ctx, "K", "1.0.0", "stable")
	wantKind(t, err, ErrSignature, "forged sha256")
	ns, err := client(t, "nosha").CheckUpdate(ctx, "K", "1.0.0", "stable")
	if err != nil || ns.SHA256 != "" {
		t.Fatalf("nosha %v %+v", err, ns)
	}
	wantKind(t, VerifyDownload(ns, f), ErrSignature, "no sha256")
	_, err = client(t, "nov2").CheckUpdate(ctx, "K", "1.0.0", "stable")
	wantKind(t, err, ErrSignature, "an answer without signature_v2")
	if _, err := client(t, "needhwid").CheckUpdate(ctx, "K", "1.0.0", "stable"); err != nil {
		t.Fatalf("the device id was not sent: %v", err)
	}
	if _, err := client(t, "needplatform").CheckUpdate(ctx, "K", "1.0.0", "stable"); err != nil {
		t.Fatalf("the platform was not sent: %v", err)
	}
	_, err = client(t, "notbeta").CheckUpdate(ctx, "K", "1.0.0", "beta")
	var ue *Error
	if !errors.As(err, &ue) || ue.Code != "not_in_beta" || !IsRefusal(err) {
		t.Fatalf("an update refusal must keep the server's code: %v", err)
	}
}

func TestOfflineLicense(t *testing.T) {
	tok := func(c string) string { return getJSON("/offline?case=" + c)["token"].(string) }
	l, err := VerifyOfflineLicense(kitPub, tok("ok"), &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"})
	if err != nil || l.Customer != "Jane" || l.Key != "PY-OFFLINE" || !l.FeatureBool("pro") || l.ExpiresAt < time.Now().Unix() {
		t.Fatalf("%v %+v", err, l)
	}
	if l, err := VerifyOfflineLicense(kitPub, tok("anydevice"), &OfflineOptions{HWID: "whatever", ProductID: "prod_A"}); err != nil || l.ExpiresAt != 0 {
		t.Fatal("anydevice", err)
	}
	cases := []struct {
		token string
		opts  *OfflineOptions
		want  *Error
	}{
		{tok("ok"), &OfflineOptions{HWID: "other", ProductID: "prod_A"}, ErrInvalidLicense},
		{tok("prodB"), &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"}, ErrProductMismatch},
		{tok("expired"), &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"}, ErrInvalidLicense},
		{tok("badexpiry"), &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"}, ErrInvalidLicense},
		{tok("tampered"), &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"}, ErrSignature},
		{"garbage", &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"}, ErrSignature},
		{tok("ok") + ".extra", &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"}, ErrSignature},
	}
	for i, c := range cases {
		_, err := VerifyOfflineLicense(kitPub, c.token, c.opts)
		wantKind(t, err, c.want, fmt.Sprint("offline case ", i))
	}
	path := filepath.Join(t.TempDir(), "license.lic")
	if err := os.WriteFile(path, []byte(tok("ok")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOfflineLicense(kitPub, path, &OfflineOptions{HWID: "hw-1", ProductID: "prod_A"}); err != nil {
		t.Fatal("from a path:", err)
	}
}

func TestHWIDMatchesNodeSDK(t *testing.T) {
	h := HWID()
	if len(h) != 64 || strings.ToLower(h) != h || strings.Trim(h, "0123456789abcdef") != "" {
		t.Fatalf("bad hwid %q", h)
	}
	nodeSDK, _ := filepath.Abs(filepath.Join("..", "node", "dist", "esm", "index.js"))
	if _, err := os.Stat(nodeSDK); err != nil {
		t.Skip("Node SDK not built")
	}
	url := "file:///" + strings.TrimPrefix(filepath.ToSlash(nodeSDK), "/")
	out, err := exec.Command("node", "--input-type=module", "-e", fmt.Sprintf("import(%q).then(m => console.log(m.getHwid()))", url)).Output()
	if err != nil || strings.TrimSpace(string(out)) != h {
		t.Fatalf("Node and Go disagree on this machine's id: %q vs %q (%v)", strings.TrimSpace(string(out)), h, err)
	}
}

func TestUserAgentAndConcurrency(t *testing.T) {
	c := client(t, "ok")
	f := client(t, "forged")
	var wg sync.WaitGroup
	var ok, refused atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if i%2 == 0 {
					if r, err := c.Validate(ctx, "K"); err == nil && r.Valid {
						ok.Add(1)
					}
				} else if _, err := f.Validate(ctx, "K"); errors.Is(err, ErrSignature) {
					refused.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	if ok.Load() != 20 || refused.Load() != 20 {
		t.Fatal(ok.Load(), refused.Load())
	}
	if ua := getJSON("/ua")["user_agent"]; ua != "licers-go/"+Version {
		t.Fatalf("User-Agent %v", ua)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, k := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		_, err := New(k, nil)
		wantKind(t, err, ErrConfig, "public key "+k)
	}
	if _, err := New(kitPub, nil); err != nil {
		t.Fatal("nil options must work:", err)
	}
	var e error = &Error{Kind: KindSignature, Message: "x"}
	if errors.Is(e, ErrNetwork) || !errors.Is(e, ErrSignature) || KindSignature.String() != "signature" {
		t.Fatal("errors.Is semantics")
	}
}

func TestOfflineHugeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "huge.lic")
	if err := os.WriteFile(p, []byte(strings.Repeat("A", 70*1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOfflineLicense(kitPub, p, &OfflineOptions{ProductID: "prod_A"}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("huge file: %v", err)
	}
}

// A 429 on any call is a rate limit (matches ErrNetwork), never "invalid".
func TestRateLimitedEverywhere(t *testing.T) {
	c := client(t, "busy")
	_, err := c.Validate(ctx, "K")
	wantKind(t, err, ErrRateLimited, "validate")
	if le := err.(*Error); le.Status != 429 || le.RetryAfter != 7 || !IsNetwork(err) || IsRefusal(err) {
		t.Fatalf("validate: %+v", le)
	}
	_, err = c.RecordUsage(ctx, "K", 1)
	wantKind(t, err, ErrRateLimited, "usage")
	_, err = c.GetVariables(ctx, "K")
	wantKind(t, err, ErrRateLimited, "variables")
	_, err = c.CheckUpdate(ctx, "K", "1.0.0", "stable")
	wantKind(t, err, ErrRateLimited, "update")
	// The seller's monthly quota: still a rate limit, with the seller's text and the code.
	_, err = client(t, "quota").Validate(ctx, "K")
	wantKind(t, err, ErrRateLimited, "quota")
	if le := err.(*Error); le.Code != "quota_exceeded" || le.Message != "Seller quota text" {
		t.Fatalf("quota: %+v", le)
	}
}

// An answer over 1 MB is refused.
func TestHugeReplyRefused(t *testing.T) {
	_, err := client(t, "huge").Validate(ctx, "K")
	wantKind(t, err, ErrProtocol, "huge")
}

// A 250-character device id is sent whole on seats and deactivation, as on
// validate (it was cut to 200: another device, and a different signed id).
func TestLongDeviceIDSentWhole(t *testing.T) {
	long := func(o *Options) { o.HWID = strings.Repeat("d", 250) }
	if _, err := client(t, "hwid250", long).Deactivate(ctx, "K"); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	if _, err := client(t, "hwid250", long).Lease(ctx, "K"); err != nil {
		t.Fatalf("lease: %v", err)
	}
}

// An id longer than the server takes (256) is cut the same way on every call, signed
// answers and offline request codes included.
func TestTooLongDeviceIDCutEverywhere(t *testing.T) {
	c := client(t, "hwid300", func(o *Options) { o.HWID = strings.Repeat("d", 300) })
	if r, err := c.Validate(ctx, "K"); err != nil || !r.Valid {
		t.Fatalf("validate: %v %v", r, err)
	}
	if _, err := c.RecordUsage(ctx, "K", 1); err != nil {
		t.Fatalf("usage: %v", err)
	}
	if _, err := c.GetVariables(ctx, "K"); err != nil {
		t.Fatalf("variables: %v", err)
	}
	if _, err := c.CheckUpdate(ctx, "K", "1.0.0", "stable"); err != nil {
		t.Fatalf("update: %v", err)
	}
	if _, err := c.Lease(ctx, "K"); err != nil {
		t.Fatalf("lease: %v", err)
	}
	if _, err := c.Deactivate(ctx, "K"); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	if got := deviceID(strings.Repeat("d", 300)); len(got) != 256 {
		t.Fatalf("request codes: %d characters", len(got))
	}
}

// Deactivate: the key and this device go to the server; refusals carry its code.
func TestDeactivate(t *testing.T) {
	left, err := client(t, "ok").Deactivate(ctx, "K")
	if err != nil || left != 2 {
		t.Fatalf("deactivate: %d %v", left, err)
	}
	for _, sc := range []struct{ scenario, code string }{{"notbound", "not_activated"}, {"limit", "deactivation_limit"}, {"off", "deactivation_off"}} {
		_, err := client(t, sc.scenario).Deactivate(ctx, "K")
		wantKind(t, err, ErrInvalidLicense, sc.scenario)
		if le := err.(*Error); le.Code != sc.code || le.Message == "" {
			t.Fatalf("%s: %+v", sc.scenario, le)
		}
	}
	_, err = client(t, "busy").Deactivate(ctx, "K")
	wantKind(t, err, ErrRateLimited, "busy")
	if IsRefusal(err) {
		t.Fatal("a rate limit is not a refusal")
	}
}

// The product is sent on every call, so the server refuses another product's key
// before it spends credits or answers (the pinned scenario refuses as it does).
func TestProductSentOnEveryCall(t *testing.T) {
	c := client(t, "pinned", func(o *Options) { o.ProductID = "prod_B" })
	_, err := c.RecordUsage(ctx, "K", 1)
	wantKind(t, err, ErrInvalidLicense, "usage refused by the server")
	_, err = c.GetVariables(ctx, "K")
	wantKind(t, err, ErrInvalidLicense, "variables refused by the server")
	_, err = c.CheckUpdate(ctx, "K", "1.0.0", "stable")
	wantKind(t, err, ErrInvalidLicense, "update refused by the server")
}
