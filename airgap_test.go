package licers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAirgapRequestAnswerReturnAndClock(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pk := base64.StdEncoding.EncodeToString(pub)
	dir := t.TempDir()
	lic := func(p map[string]any) string {
		b, _ := json.Marshal(p)
		pb := base64.StdEncoding.EncodeToString(b)
		return pb + "." + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(pb)))
	}
	decode := func(code, prefix string) map[string]any {
		if !strings.HasPrefix(code, prefix) {
			t.Fatalf("code %q has no %s", code, prefix)
		}
		b, err := base64.RawURLEncoding.DecodeString(code[len(prefix):])
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	wantCode := func(err error, code, what string) {
		t.Helper()
		e, ok := err.(*Error)
		if !ok || e.Code != code {
			t.Fatalf("%s: want %s, got %v", what, code, err)
		}
	}
	now := time.Now().Unix()

	req, err := CreateOfflineRequest("KEY-1", &RequestOptions{ProductID: "prod_A", HWID: "hw-air", DeviceName: "Lab PC", AppVersion: "2.0", StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	j := decode(req.Code, "LCR1.")
	if j["k"] != "KEY-1" || j["h"] != "hw-air" || j["p"] != "prod_A" || j["dn"] != "Lab PC" || j["av"] != "2.0" || j["n"] != req.Nonce || len(req.Nonce) < 16 {
		t.Fatalf("request %v", j)
	}
	if !strings.HasPrefix(req.URL, DefaultActivateURL+"#r=LCR1.") {
		t.Fatal(req.URL)
	}
	base := map[string]any{"v": 2, "license_id": "L1", "key_hint": "EY-1", "product_id": "prod_A", "hwid": "hw-air", "issued_at": now, "expires_at": now + 86400, "features": map[string]any{"pro": true}, "grant_id": "g1"}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	opts := &OfflineOptions{HWID: "hw-air", ProductID: "prod_A", StateDir: dir}
	save := filepath.Join(dir, "app", "license.lic")

	// Not an answer to this machine's request.
	_, err = ActivateOfflineLicense(pk, lic(with(map[string]any{"nonce": "someone-elses-nonce-0", "activate_by": now + 3600})), save, opts)
	wantCode(err, "not_requested", "another nonce")
	_, err = ActivateOfflineLicense(pk, lic(base), save, opts)
	wantCode(err, "not_requested", "a file without nonce")
	// Answered too late.
	_, err = ActivateOfflineLicense(pk, lic(with(map[string]any{"nonce": req.Nonce, "activate_by": now - 10})), save, opts)
	wantCode(err, "activation_window", "late")
	// Edited: signature.
	good := lic(with(map[string]any{"nonce": req.Nonce, "activate_by": now + 3600}))
	if _, err := ActivateOfflineLicense(pk, good[:10]+"x"+good[11:], save, opts); err == nil {
		t.Fatal("an edited answer was taken")
	}
	// The answer: saved, then used up.
	l, err := ActivateOfflineLicense(pk, good, save, opts)
	if err != nil || l.GrantID != "g1" || l.Nonce != req.Nonce || !l.FeatureBool("pro") {
		t.Fatalf("%v %+v", err, l)
	}
	if b, _ := os.ReadFile(save); strings.TrimSpace(string(b)) != good {
		t.Fatal("not saved")
	}
	_, err = ActivateOfflineLicense(pk, good, save, opts)
	wantCode(err, "not_requested", "the same answer twice")

	// The file can't be put in place (a folder is there): the request still counts.
	again := func() string {
		r, err := CreateOfflineRequest("KEY-1", &RequestOptions{HWID: "hw-air", StateDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		return lic(with(map[string]any{"nonce": r.Nonce, "activate_by": now + 3600}))
	}
	a1, folder := again(), filepath.Join(dir, "blocked.lic")
	if err := os.MkdirAll(filepath.Join(folder, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ActivateOfflineLicense(pk, a1, folder, opts); err == nil {
		t.Fatal("saved over a folder")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Fatal("temporary files left:", left)
	}
	if _, err := ActivateOfflineLicense(pk, a1, filepath.Join(dir, "ok.lic"), opts); err != nil {
		t.Fatal("after a failed save:", err)
	}
	// Eight copies with the same answer at once: one gets it.
	a2, race := again(), filepath.Join(dir, "race")
	start, out := make(chan struct{}), make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func(i int) {
			<-start
			_, err := ActivateOfflineLicense(pk, a2, filepath.Join(race, fmt.Sprintf("%d.lic", i)), opts)
			out <- err
		}(i)
	}
	close(start)
	won := 0
	for i := 0; i < 8; i++ {
		if err := <-out; err == nil {
			won++
		} else {
			wantCode(err, "not_requested", "the others")
		}
	}
	if left, _ := os.ReadDir(race); won != 1 || len(left) != 1 {
		t.Fatalf("%d copies got one answer, %d files", won, len(left))
	}
	if _, err := VerifyOfflineLicense(pk, save, opts); err != nil {
		t.Fatal("check at start:", err)
	}

	// Clock guard: behind the issue time, then set back from the latest time seen.
	_, err = VerifyOfflineLicense(pk, lic(with(map[string]any{"issued_at": now + 3600})), opts)
	wantCode(err, "clock_behind", "issued in the future")
	_ = updateOfflineState(dir, func(s *offlineState) { s.Seen = now + 3*86400 })
	_, err = VerifyOfflineLicense(pk, save, opts)
	wantCode(err, "clock_set_back", "clock set back")
	off := *opts
	off.NoClockGuard = true
	if _, err := VerifyOfflineLicense(pk, save, &off); err != nil {
		t.Fatal("NoClockGuard:", err)
	}
	_ = updateOfflineState(dir, func(s *offlineState) { s.Seen = now - 7200 })
	if _, err := VerifyOfflineLicense(pk, save, opts); err != nil || readOfflineState(dir).Seen < now {
		t.Fatal("the latest time seen moves on:", err, readOfflineState(dir).Seen)
	}

	// Return: needs the real file, deletes it, and the same file is refused after.
	if _, err := ReturnOfflineLicense(pk, "not-a-file.lic", "", dir); err == nil {
		t.Fatal("returned a missing file")
	}
	other := filepath.Join(dir, "other.lic")
	_ = os.WriteFile(other, []byte(good[:10]+"x"+good[11:]), 0o600)
	if _, err := ReturnOfflineLicense(pk, other, "", dir); err == nil || readOfflineState(dir).Returned != nil {
		t.Fatal("an edited file was returned")
	}
	// Signed with another key: refused, kept on disk, not remembered as returned.
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	fb, _ := json.Marshal(with(map[string]any{"grant_id": "g-forged"}))
	fp := base64.StdEncoding.EncodeToString(fb)
	forged := filepath.Join(dir, "forged.lic")
	_ = os.WriteFile(forged, []byte(fp+"."+base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, []byte(fp)))), 0o600)
	if _, err := ReturnOfflineLicense(pk, forged, "", dir); err == nil || readOfflineState(dir).Returned != nil {
		t.Fatal("a file signed by another key was returned")
	}
	if _, err := os.Stat(forged); err != nil {
		t.Fatal("a file signed by another key was deleted")
	}
	old := filepath.Join(dir, "old.lic")
	_ = os.WriteFile(old, []byte(lic(map[string]any{"v": 2, "license_id": "L1", "product_id": "prod_A"})), 0o600)
	_, err = ReturnOfflineLicense(pk, old, "", dir)
	wantCode(err, "no_return", "a file without grant id")
	// A file that can't be deleted (open elsewhere, on Windows) still gives the code, and
	// is refused here; the same call again gives it again.
	if runtime.GOOS == "windows" {
		held, err := os.Open(save)
		if err != nil {
			t.Fatal(err)
		}
		kept, err := ReturnOfflineLicense(pk, save, "", dir)
		_, there := os.Stat(save)
		held.Close()
		if err != nil || there != nil || decode(kept.Code, "LCX1.")["g"] != "g1" {
			t.Fatalf("a file in use: %v, still there: %v", err, there)
		}
	}
	// Asked first: the file stays.
	q, err := CreateOfflineReturnCheck(pk, save, "", dir)
	if err != nil || decode(q.Code, "LCQ1.")["g"] != "g1" || !strings.HasSuffix(q.URL, "#x="+q.Code) {
		t.Fatalf("return check: %v %+v", err, q)
	}
	if _, err := os.Stat(save); err != nil {
		t.Fatal("the check deleted the file")
	}
	ret, err := ReturnOfflineLicense(pk, save, "https://example.test/activate/", dir)
	if err != nil {
		t.Fatal(err)
	}
	if p := PendingOfflineReturn("", dir); p == nil || p.Code != ret.Code {
		t.Fatalf("the return code was not kept: %+v", p)
	}
	if PendingOfflineReturn("", t.TempDir()) != nil {
		t.Fatal("a pending return from nowhere")
	}
	x := decode(ret.Code, "LCX1.")
	if x["g"] != "g1" || x["l"] != "L1" || x["h"] != "hw-air" || !strings.HasPrefix(ret.URL, "https://example.test/activate#x=") {
		t.Fatalf("return %v %s", x, ret.URL)
	}
	if _, err := os.Stat(save); !os.IsNotExist(err) {
		t.Fatal("the file was not deleted")
	}
	_, err = VerifyOfflineLicense(pk, good, opts)
	wantCode(err, "returned", "a returned file")

	// Pending requests: the newest 20 only.
	for i := 0; i < 25; i++ {
		if _, err := CreateOfflineRequest("KEY-1", &RequestOptions{HWID: "h", StateDir: dir}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(readOfflineState(dir).Pending); n != 20 {
		t.Fatalf("pending %d", n)
	}
	// A folder that can't be written: the request is refused, not lost.
	blocked := filepath.Join(dir, "blocked")
	_ = os.WriteFile(blocked, []byte("x"), 0o600)
	if _, err := CreateOfflineRequest("KEY-1", &RequestOptions{HWID: "h", StateDir: filepath.Join(blocked, "sub")}); err == nil {
		t.Fatal("a request that could not be saved")
	}
}

func TestCheckinRenewal(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pk := base64.StdEncoding.EncodeToString(pub)
	dir := t.TempDir()
	now := time.Now().Unix()
	lic := func(extra map[string]any) string {
		m := map[string]any{"v": 2, "license_id": "L1", "product_id": "prod_A", "hwid": "h1", "issued_at": now - 20*86400, "grant_id": "g1", "renewable": true, "features": map[string]any{}}
		for k, v := range extra {
			if v == nil {
				m[k] = nil
				continue
			}
			m[k] = v
		}
		b, _ := json.Marshal(m)
		pb := base64.StdEncoding.EncodeToString(b)
		return pb + "." + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(pb)))
	}
	code := func(err error) string {
		if e, ok := err.(*Error); ok {
			return e.Code
		}
		return "<" + func() string {
			if err == nil {
				return "nil"
			}
			return err.Error()
		}() + ">"
	}
	opts := &OfflineOptions{HWID: "h1", ProductID: "prod_A", StateDir: dir}
	// Ended while the key goes on (or never ends): renewal is due, not "expired".
	if _, err := VerifyOfflineLicense(pk, lic(map[string]any{"expires_at": now - 60, "key_expires_at": now + 86400}), opts); code(err) != "renewal_due" {
		t.Fatal("key goes on:", err)
	}
	if _, err := VerifyOfflineLicense(pk, lic(map[string]any{"expires_at": now - 60, "key_expires_at": nil}), opts); code(err) != "renewal_due" {
		t.Fatal("key never ends:", err)
	}
	// The key itself ended, or the file doesn't renew: plainly expired.
	for _, x := range []map[string]any{{"expires_at": now - 60, "key_expires_at": now - 60}, {"expires_at": now - 60, "renewable": false}} {
		_, err := VerifyOfflineLicense(pk, lic(x), opts)
		if err == nil || code(err) == "renewal_due" || !strings.Contains(err.Error(), "expired") {
			t.Fatal("plain expiry:", err)
		}
	}
	if l, err := VerifyOfflineLicense(pk, lic(map[string]any{"issued_at": now, "expires_at": now + 3600, "key_expires_at": now + 7200}), opts); err != nil || !l.Renewable || l.KeyExpiresAt != now+7200 {
		t.Fatal("running file:", l, err)
	}

	// A renewal code from the saved file (an ended one too): no key in it.
	save := filepath.Join(dir, "app.lic")
	if err := os.WriteFile(save, []byte(lic(map[string]any{"expires_at": now - 60, "key_expires_at": nil})), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := CreateOfflineRenewal(pk, save, &RenewalOptions{AppVersion: "2.1", StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.URL, DefaultActivateURL+"#n=LCN1.") || r.URL != DefaultActivateURL+"#n="+r.Code {
		t.Fatal(r.URL)
	}
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(r.Code, "LCN1."))
	var j map[string]any
	_ = json.Unmarshal(b, &j)
	if j["g"] != "g1" || j["l"] != "L1" || j["h"] != "h1" || j["n"] != r.Nonce || j["av"] != "2.1" || j["k"] != nil || len(r.Nonce) < 16 {
		t.Fatalf("renewal code %v", j)
	}
	// The answer replaces the file, once.
	ans := lic(map[string]any{"issued_at": now, "expires_at": now + 30*86400, "key_expires_at": nil, "nonce": r.Nonce, "activate_by": now + 7*86400})
	if l, err := ActivateOfflineLicense(pk, ans, save, opts); err != nil || l.ExpiresAt != now+30*86400 {
		t.Fatal("renewal answer:", err)
	}
	if got, _ := os.ReadFile(save); strings.TrimSpace(string(got)) != ans {
		t.Fatal("file not replaced")
	}
	if _, err := ActivateOfflineLicense(pk, ans, save, opts); code(err) != "not_requested" {
		t.Fatal("taken twice:", err)
	}
	// Refused: someone else's file, an old file without ids, a returned file.
	tampered := "e" + ans[1:]
	if ans[0] == 'e' {
		tampered = "f" + ans[1:]
	}
	if _, err := CreateOfflineRenewal(pk, tampered, &RenewalOptions{StateDir: dir}); err == nil || !errors.Is(err, ErrSignature) {
		t.Fatal("tampered:", err)
	}
	if _, err := CreateOfflineRenewal(pk, lic(map[string]any{"grant_id": nil, "expires_at": nil}), &RenewalOptions{StateDir: dir}); code(err) != "not_renewable" {
		t.Fatal("no grant:", err)
	}
	if _, err := ReturnOfflineLicense(pk, save, "", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateOfflineRenewal(pk, ans, &RenewalOptions{StateDir: dir}); code(err) != "returned" {
		t.Fatal("returned:", err)
	}
	// The client: its own page and app version.
	c, err := New(pk, &Options{APIURL: "https://lic.example.test/", AppVersion: "3.1"})
	if err != nil {
		t.Fatal(err)
	}
	save2 := filepath.Join(dir, "app2.lic")
	_ = os.WriteFile(save2, []byte(lic(map[string]any{"grant_id": "g2", "expires_at": now + 86400})), 0o600)
	cr, err := c.OfflineRenewal(save2, &RenewalOptions{StateDir: dir})
	if err != nil || !strings.HasPrefix(cr.URL, "https://lic.example.test/activate#n=LCN1.") {
		t.Fatal(err, cr)
	}
	b, _ = base64.RawURLEncoding.DecodeString(strings.TrimPrefix(cr.Code, "LCN1."))
	if !strings.Contains(string(b), `"av":"3.1"`) {
		t.Fatal(string(b))
	}
	// An unwritable state folder: refused, not a code that can never be taken.
	blocked := filepath.Join(dir, "blocked")
	_ = os.WriteFile(blocked, []byte("x"), 0o600)
	if _, err := CreateOfflineRenewal(pk, save2, &RenewalOptions{StateDir: filepath.Join(blocked, "sub")}); err == nil {
		t.Fatal("saved nowhere")
	}
}

func TestOfflineCredits(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pk := base64.StdEncoding.EncodeToString(pub)
	dir := t.TempDir()
	now := time.Now().Unix()
	lic := func(extra map[string]any) string {
		m := map[string]any{"v": 2, "license_id": "L1", "product_id": "prod_A", "hwid": "h1", "issued_at": now - 60, "expires_at": now + 86400, "grant_id": "g1", "renewable": true, "key_expires_at": nil, "credits": 10, "features": map[string]any{}}
		for k, v := range extra {
			if v == "<none>" {
				delete(m, k)
				continue
			}
			m[k] = v
		}
		b, _ := json.Marshal(m)
		pb := base64.StdEncoding.EncodeToString(b)
		return pb + "." + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(pb)))
	}
	decode := func(code string) map[string]any {
		b, _ := base64.RawURLEncoding.DecodeString(code[5:])
		d := json.NewDecoder(strings.NewReader(string(b)))
		d.UseNumber()
		var m map[string]any
		_ = d.Decode(&m)
		return m
	}
	o := &OfflineOptions{HWID: "h1", ProductID: "prod_A", StateDir: dir}
	save := filepath.Join(dir, "app.lic")
	_ = os.WriteFile(save, []byte(lic(nil)), 0o600)
	want := func(c *OfflineCredits, err error, used, rem, cr int64, what string) {
		t.Helper()
		if err != nil || c.Used != used || c.Remaining != rem || c.Credits != cr {
			t.Fatalf("%s: %+v %v", what, c, err)
		}
	}
	c, err := UseOfflineCredits(pk, save, 0, o)
	want(c, err, 0, 10, 10, "0 only reads")
	c, err = UseOfflineCredits(pk, save, 3, o)
	want(c, err, 3, 7, 10, "3")
	c, err = UseOfflineCredits(pk, save, 7, o)
	want(c, err, 10, 0, 10, "all")
	_, err = UseOfflineCredits(pk, save, 1, o)
	if e, ok := err.(*Error); !ok || e.Kind != KindUsageExceeded || e.Reported == nil || e.Reported.Used != 10 {
		t.Fatal("none left:", err)
	}
	c, err = UseOfflineCredits(pk, save, 0, o)
	want(c, err, 10, 0, 10, "a refused spend spends nothing")
	for _, bad := range []int64{-1, 1_000_001} {
		if _, err := UseOfflineCredits(pk, save, bad, o); err == nil {
			t.Fatal("amount", bad)
		}
	}
	// Only on a file that passes every check, and that carries credits.
	if _, err := UseOfflineCredits(pk, lic(map[string]any{"expires_at": now - 1, "renewable": false}), 1, o); !errors.Is(err, ErrInvalidLicense) {
		t.Fatal("ended:", err)
	}
	if _, err := UseOfflineCredits(pk, lic(map[string]any{"hwid": "other"}), 1, o); !errors.Is(err, ErrInvalidLicense) {
		t.Fatal("other device:", err)
	}
	if _, err := UseOfflineCredits(pk, lic(map[string]any{"credits": "<none>"}), 1, o); err == nil || err.(*Error).Code != "no_offline_credits" {
		t.Fatal("no credits:", err)
	}
	good := lic(nil)
	forged := "e" + good[1:]
	if good[0] == 'e' {
		forged = "f" + good[1:]
	}
	if _, err := UseOfflineCredits(pk, forged, 1, o); !errors.Is(err, ErrSignature) {
		t.Fatal("forged:", err)
	}
	// A renewal code reports the count for this version of the file.
	r, err := CreateOfflineRenewal(pk, save, &RenewalOptions{StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if j := decode(r.Code); j["u"] != json.Number("10") || j["i"] != json.Number(fmt.Sprint(now-60)) {
		t.Fatalf("renewal report %v", j)
	}
	// The renewed file is a new version: its own count, the old one's dropped.
	if _, err := ActivateOfflineLicense(pk, lic(map[string]any{"issued_at": now, "credits": 5, "nonce": r.Nonce, "activate_by": now + 600}), save, o); err != nil {
		t.Fatal(err)
	}
	c, err = UseOfflineCredits(pk, save, 2, o)
	want(c, err, 2, 3, 5, "renewed")
	if st := readOfflineState(dir); len(st.CreditsUsed) != 1 || st.CreditsUsed[fmt.Sprintf("g1:%d", now)] != 2 {
		t.Fatalf("counts %v", st.CreditsUsed)
	}
	// A file without credits: no count in its codes.
	plain := filepath.Join(dir, "plain.lic")
	_ = os.WriteFile(plain, []byte(lic(map[string]any{"grant_id": "g2", "credits": "<none>"})), 0o600)
	pr, err := CreateOfflineRenewal(pk, plain, &RenewalOptions{StateDir: dir})
	if j := decode(pr.Code); err != nil || j["u"] != nil || j["i"] != nil {
		t.Fatalf("plain report %v %v", j, err)
	}
	// The return code reports it too, and the count goes with the file. Credits another
	// copy spends while the file is being returned are in it: counted under the lock.
	unlock, err := lockState(offlineStateFile(dir))
	if err != nil {
		t.Fatal(err)
	}
	var ret *OfflineCode
	done := make(chan struct{})
	go func() { ret, err = ReturnOfflineLicense(pk, save, "", dir); close(done) }()
	time.Sleep(200 * time.Millisecond)
	st := readOfflineState(dir)
	st.CreditsUsed[fmt.Sprintf("g1:%d", now)] = 3
	sb, _ := json.Marshal(st)
	_ = os.WriteFile(offlineStateFile(dir), sb, 0o600)
	unlock()
	<-done
	if j := decode(ret.Code); err != nil || j["u"] != json.Number("3") || j["i"] != json.Number(fmt.Sprint(now)) || j["g"] != "g1" || j["h"] != "h1" {
		t.Fatalf("return report %v %v", j, err)
	}
	if st := readOfflineState(dir); len(st.CreditsUsed) != 0 {
		t.Fatalf("counts left %v", st.CreditsUsed)
	}
	// The client, with its product; a count that can't be saved spends nothing.
	save3 := filepath.Join(dir, "app3.lic")
	_ = os.WriteFile(save3, []byte(lic(map[string]any{"grant_id": "g3"})), 0o600)
	// Options without a product id: the client's own product decides.
	oc := *o
	oc.ProductID = ""
	cl, _ := New(pk, &Options{ProductID: "prod_A"})
	c, err = cl.UseOfflineCredits(save3, 4, &oc)
	want(c, err, 4, 6, 10, "client")
	cl2, _ := New(pk, &Options{ProductID: "prod_B"})
	if _, err := cl2.UseOfflineCredits(save3, 1, &oc); !errors.Is(err, ErrProductMismatch) {
		t.Fatal("other product:", err)
	}
	// 2.0.0: no product id anywhere is refused before the file is read.
	none, _ := New(pk, nil)
	isReq := func(err error) bool {
		return errors.Is(err, ErrConfig) && strings.Contains(err.Error(), "ProductID is required")
	}
	if _, err := none.UseOfflineCredits(save3, 0, &oc); !isReq(err) {
		t.Fatal("client without a product:", err)
	}
	if _, err := VerifyOfflineLicense(pk, save3, &oc); !isReq(err) {
		t.Fatal("verify without a product:", err)
	}
	if _, err := VerifyOfflineLicense(pk, save3, nil); !isReq(err) {
		t.Fatal("verify with nil options:", err)
	}
	if _, err := ActivateOfflineLicense(pk, save3, filepath.Join(dir, "b.lic"), &oc); !isReq(err) {
		t.Fatal("activate without a product:", err)
	}
	if _, err := none.CheckOffline(save3, &oc); !isReq(err) {
		t.Fatal("check without a product:", err)
	}
	blocked := filepath.Join(dir, "blocked")
	_ = os.WriteFile(blocked, []byte("x"), 0o600)
	if _, err := UseOfflineCredits(pk, save3, 1, &OfflineOptions{HWID: "h1", ProductID: "prod_A", StateDir: filepath.Join(blocked, "sub"), NoClockGuard: true}); err == nil {
		t.Fatal("counted nowhere")
	}
}

func TestClientOfflineHelpers(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	c, err := New(base64.StdEncoding.EncodeToString(pub), &Options{ProductID: "prod_A", APIURL: "https://lic.example.test/"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.OfflineRequest("K", &RequestOptions{HWID: "h1", StateDir: t.TempDir()})
	if err != nil || !strings.HasPrefix(r.URL, "https://lic.example.test/activate#r=") || !strings.Contains(string(mustDecode(t, r.Code)), `"p":"prod_A"`) {
		t.Fatalf("%v %+v", err, r)
	}
	if c.publicKeyB64() != base64.StdEncoding.EncodeToString(pub) {
		t.Fatal("public key")
	}
}

func mustDecode(t *testing.T, code string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, "LCR1."))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
