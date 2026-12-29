package licers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Air-gapped activation: the offline machine shows a request code, the
// customer answers it at DefaultActivateURL on any connected device, and the
// app takes the signed file once. A return code gives the device place back.

// DefaultActivateURL is where customers answer request codes and return files.
const DefaultActivateURL = "https://licers.com/activate"

// ClockAllowance is how far (seconds) the clock may go back from the latest
// time this machine has seen before offline files are refused.
const ClockAllowance = 24 * 3600

// A file "made in the future" by more than this means the clock is behind.
const issueSkew = 600

// OfflineCode is a code for the offline machine to show, and the page address
// with it (for a QR code).
type OfflineCode struct {
	// Code is what to show: "LCR1." (request), "LCN1." (renewal) or "LCX1."
	// (return), then base64url. The customer enters it at the activate page.
	Code string
	// URL is the activate page with the code in it, for a link or a QR code.
	URL string
	// Nonce is the request's one-time number (request codes only).
	Nonce string
}

// RequestOptions are the optional parts of an offline request.
type RequestOptions struct {
	// ProductID is your product: the activate page refuses a key of another one.
	ProductID  string
	HWID       string // "" = HWID()
	DeviceName string // "" = the host name
	// AppVersion is your app's version, sent with the request.
	AppVersion string
	// ActivateURL is the page that answers codes ("" = DefaultActivateURL).
	ActivateURL string
	// StateDir is where the SDK keeps its open requests ("" = the device id's
	// folder). Use the same folder for ActivateOfflineLicense.
	StateDir string
}

// offlineState is what this machine remembers, in offline_state.json next to
// the device id: the latest time seen, open requests and returned files.
type offlineState struct {
	Seen     int64            `json:"seen,omitempty"`
	Pending  map[string]int64 `json:"pending,omitempty"`
	Returned []string         `json:"returned,omitempty"`
	// ReturnCode is the last return's code, until a new file is activated.
	ReturnCode string `json:"return_code,omitempty"`
	// CreditsUsed counts offline credits per version of a file ("grant:issued_at").
	CreditsUsed map[string]int64 `json:"credits_used,omitempty"`
}

func offlineStateFile(dir string) string {
	if dir == "" {
		dir = dataDir()
	}
	return filepath.Join(dir, "offline_state.json")
}

func readOfflineState(dir string) offlineState {
	var s offlineState
	b, err := os.ReadFile(offlineStateFile(dir))
	if err != nil || json.Unmarshal(b, &s) != nil {
		return offlineState{}
	}
	return s
}

// lockState lets one copy of the app at a time between reading the state and
// writing it back: copies running together each read the same count and the
// last write won, so credits the others spent were never counted. A lock file
// made only if it does not exist; one left by a copy that crashed is taken
// after 10 s.
func lockState(p string) (unlock func(), err error) {
	lock := p + ".lock"
	start := time.Now()
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { _ = os.Remove(lock) }, nil
		}
		if os.IsExist(err) {
			if st, serr := os.Stat(lock); serr == nil && time.Since(st.ModTime()) > 10*time.Second {
				_ = os.Remove(lock)
				continue
			}
			if time.Since(start) > 15*time.Second {
				return nil, fmt.Errorf("offline state is locked: %s", lock)
			}
		} else if !os.IsPermission(err) || time.Since(start) > 2*time.Second {
			// Windows: a lock just removed by another copy can't be made again
			// for a moment. A folder that can't be written stays so.
			return nil, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// updateOfflineState reads, changes and writes the state in one go (written
// whole to a temporary file, then moved into place), under lockState.
func updateOfflineState(dir string, change func(*offlineState)) error {
	p := offlineStateFile(dir)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	unlock, err := lockState(p)
	if err != nil {
		return err
	}
	defer unlock()
	s := readOfflineState(dir)
	change(&s)
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	rnd := make([]byte, 4)
	_, _ = rand.Read(rnd)
	tmp := fmt.Sprintf("%s.%d.%s", p, os.Getpid(), hex.EncodeToString(rnd))
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return replaceFile(tmp, p)
}

// replaceFile moves tmp over p, or removes tmp and says why not. Windows refuses to
// replace a file another copy is reading at that moment: wait for the read to end
// (2 s at most).
func replaceFile(tmp, p string) error {
	for i := 0; ; i++ {
		err := os.Rename(tmp, p)
		if err == nil {
			return nil
		}
		if runtime.GOOS != "windows" || i >= 200 {
			_ = os.Remove(tmp)
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func codedErr(k Kind, code, msg string) *Error {
	e := newErr(k, "%s", msg)
	e.Code = code
	return e
}

// numInt reads a whole JSON number, 0 if absent or not a number.
func numInt(v any) int64 {
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return i
		}
		if f, err := n.Float64(); err == nil {
			return int64(f)
		}
	}
	return 0
}

func codeURL(base, part, code string) string {
	if base == "" {
		base = DefaultActivateURL
	}
	return strings.TrimRight(base, "/") + "#" + part + "=" + code
}

func makeCode(prefix string, body map[string]any) string {
	b, _ := json.Marshal(body)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// requestPlatform is the platform as online checks send it (an OS-locked key reads it).
func requestPlatform() string {
	name := map[string]string{"windows": "Windows", "darwin": "Darwin", "linux": "Linux", "android": "Android"}[runtime.GOOS]
	if name == "" {
		name = runtime.GOOS
	}
	return name
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// addPending remembers a request so only its answer is taken (the newest 20,
// for 30 days: a request may wait a while before someone answers it).
func addPending(stateDir, nonce string, now int64) error {
	return updateOfflineState(stateDir, func(s *offlineState) {
		if s.Pending == nil {
			s.Pending = map[string]int64{}
		}
		s.Pending[nonce] = now
		type kv struct {
			n string
			t int64
		}
		var kept []kv
		for n, t := range s.Pending {
			if t > now-30*86400 {
				kept = append(kept, kv{n, t})
			}
		}
		sort.Slice(kept, func(i, j int) bool { return kept[i].t > kept[j].t })
		if len(kept) > 20 {
			kept = kept[:20]
		}
		s.Pending = map[string]int64{}
		for _, x := range kept {
			s.Pending[x.n] = x.t
		}
	})
}

func newOfflineNonce() (string, error) {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return "", newErr(KindConfig, "no OS random number generator: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(nb), nil
}

// renewalDue: an ended file the seller wants renewed, while the key goes on.
func renewalDue(d reply) bool {
	if d["renewable"] != true {
		return false
	}
	switch e := d["key_expires_at"].(type) {
	case nil:
		return true
	case json.Number:
		f, err := e.Float64()
		return err == nil && float64(time.Now().UnixNano())/1e9 < f
	}
	return false
}

// fileCredits is the file's offline credits, nil when it carries none.
func fileCredits(d reply) *int64 {
	n, ok := d["credits"].(json.Number)
	if !ok {
		return nil
	}
	v, err := n.Int64()
	if err != nil || v < 0 {
		return nil
	}
	return &v
}

// Offline credits are counted per version of a file (a renewal is a new version).
func creditKey(grant string, issued int64) string { return fmt.Sprintf("%s:%d", grant, issued) }

// creditReport adds, to a renewal or return code, the credits used from this
// file and which version it is.
func creditReport(body map[string]any, d reply, s offlineState) {
	if fileCredits(d) == nil {
		return
	}
	issued := numInt(d["issued_at"])
	body["u"] = s.CreditsUsed[creditKey(d.str("grant_id"), issued)]
	body["i"] = issued
}

func dropCounts(s *offlineState, grant string) {
	for k := range s.CreditsUsed {
		if strings.HasPrefix(k, grant+":") {
			delete(s.CreditsUsed, k)
		}
	}
}

// OfflineCredits is what UseOfflineCredits reports.
type OfflineCredits struct {
	// Used is how many credits were spent from this file on this computer.
	Used int64
	// Remaining is how many are left in this file.
	Remaining int64
	// Credits is what the file carries in all.
	Credits int64
}

// UseOfflineCredits spends amount of the usage credits the file carries (the
// .lic text or its path), with no network. The file passes every check of
// VerifyOfflineLicense first. KindUsageExceeded when they would run past what
// the file carries (nothing spent); KindInvalidLicense with Code
// "no_offline_credits" for a file without credits. amount 0 only reads the
// count. The key's balance took the file's credits when it was made or renewed;
// what the app doesn't use stays spent. If the count can't be saved, nothing is spent. opts.ProductID is required.
func UseOfflineCredits(publicKey, tokenOrPath string, amount int64, opts *OfflineOptions) (*OfflineCredits, error) {
	if amount < 0 || amount > 1_000_000 {
		return nil, newErr(KindConfig, "amount must be a whole number from 0 to 1000000")
	}
	lic, err := VerifyOfflineLicense(publicKey, tokenOrPath, opts)
	if err != nil {
		return nil, err
	}
	if lic.Credits == nil || lic.GrantID == "" {
		return nil, codedErr(KindInvalidLicense, "no_offline_credits", "This license file carries no usage credits.")
	}
	credits, k := *lic.Credits, creditKey(lic.GrantID, lic.IssuedAt)
	used := readOfflineState(opts.StateDir).CreditsUsed[k]
	if amount == 0 {
		return &OfflineCredits{Used: used, Remaining: max(0, credits-used), Credits: credits}, nil
	}
	over := false
	err = updateOfflineState(opts.StateDir, func(s *offlineState) {
		used = s.CreditsUsed[k]
		if used+amount > credits {
			over = true
			return
		}
		used += amount
		dropCounts(s, lic.GrantID) // older versions of this file are settled
		if s.CreditsUsed == nil {
			s.CreditsUsed = map[string]int64{}
		}
		s.CreditsUsed[k] = used
	})
	if over {
		e := newErr(KindUsageExceeded, "This license file's usage credits are used up (%d of %d). Renew it for more.", used, credits)
		e.Reported = &Usage{Used: used, Limit: &credits}
		return nil, e
	}
	if err != nil {
		return nil, newErr(KindConfig, "the credits could not be counted in %s: set LICERS_HWID_DIR to a folder the app can write", filepath.Dir(offlineStateFile(opts.StateDir)))
	}
	return &OfflineCredits{Used: used, Remaining: credits - used, Credits: credits}, nil
}

// RenewalOptions are the optional parts of a renewal code.
type RenewalOptions struct {
	// AppVersion is your app's version, sent with the renewal.
	AppVersion string
	// ActivateURL is the page that answers codes ("" = DefaultActivateURL).
	ActivateURL string
	// StateDir is where the SDK keeps what it remembers ("" = the device id's folder).
	StateDir string
}

// CreateOfflineRenewal is check-in: a renewal code made from the machine's
// current file (the .lic text or its path), for any connected phone or
// computer (or show URL as a QR code). The answer is a new file for this
// machine, taken with ActivateOfflineLicense like a first answer; it replaces
// the old one. Works before the file ends and up to 30 days after, while the
// key is still good. The code holds no license key. opts may be nil.
func CreateOfflineRenewal(publicKey, tokenOrPath string, opts *RenewalOptions) (*OfflineCode, error) {
	if opts == nil {
		opts = &RenewalOptions{}
	}
	token, err := readLicenseToken(tokenOrPath)
	if err != nil {
		return nil, err
	}
	data, err := signedOffline(publicKey, token)
	if err != nil {
		return nil, err
	}
	d := reply(data)
	grant, lid := d.str("grant_id"), d.str("license_id")
	if grant == "" || lid == "" {
		return nil, codedErr(KindInvalidLicense, "not_renewable", "This license file can't be renewed with a code: make a new request code.")
	}
	state := readOfflineState(opts.StateDir)
	for _, g := range state.Returned {
		if g == grant {
			return nil, codedErr(KindInvalidLicense, "returned", "This license file was returned on this computer")
		}
	}
	nonce, err := newOfflineNonce()
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	var h any
	if hw := d.str("hwid"); hw != "" {
		h = hw
	}
	body := map[string]any{"g": grant, "l": lid, "h": h, "n": nonce, "t": now}
	creditReport(body, d, state)
	if opts.AppVersion != "" {
		body["av"] = cut(opts.AppVersion, 50)
	}
	if err := addPending(opts.StateDir, nonce, now); err != nil {
		return nil, newErr(KindConfig, "the renewal could not be saved in %s: set LICERS_HWID_DIR to a folder the app can write", filepath.Dir(offlineStateFile(opts.StateDir)))
	}
	code := makeCode("LCN1.", body)
	return &OfflineCode{Code: code, URL: codeURL(opts.ActivateURL, "n", code), Nonce: nonce}, nil
}

// CreateOfflineRequest is step 1 of air-gapped activation, on the offline
// machine: a request code to carry to any connected phone or computer (or
// show URL as a QR code). The code holds the license key, so treat it like
// the key. The answer is a .lic file for this machine only: take it with
// ActivateOfflineLicense. opts may be nil.
func CreateOfflineRequest(key string, opts *RequestOptions) (*OfflineCode, error) {
	if opts == nil {
		opts = &RequestOptions{}
	}
	k := strings.TrimSpace(key)
	if k == "" {
		return nil, newErr(KindConfig, "key is required")
	}
	hwid := deviceID(opts.HWID)
	nonce, err := newOfflineNonce()
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	body := map[string]any{"k": k, "h": hwid, "os": cut(requestPlatform(), 60), "n": nonce, "t": now}
	if opts.ProductID != "" {
		body["p"] = opts.ProductID
	}
	if opts.AppVersion != "" {
		body["av"] = cut(opts.AppVersion, 50)
	}
	name := opts.DeviceName
	if name == "" {
		name, _ = os.Hostname()
	}
	if name = cut(strings.TrimSpace(name), 100); name != "" {
		body["dn"] = name
	}
	if err := addPending(opts.StateDir, nonce, now); err != nil {
		return nil, newErr(KindConfig, "the request could not be saved in %s: set LICERS_HWID_DIR to a folder the app can write", filepath.Dir(offlineStateFile(opts.StateDir)))
	}
	code := makeCode("LCR1.", body)
	return &OfflineCode{Code: code, URL: codeURL(opts.ActivateURL, "r", code), Nonce: nonce}, nil
}

// ActivateOfflineLicense is step 2: take the answer (the .lic text or a path
// to it). It must answer a request this machine made, within its 7 days, and
// pass every check of VerifyOfflineLicense. It is saved to savePath (folders
// made if needed) and the request is used up, so the same answer is not taken
// twice. opts.ProductID is required.
func ActivateOfflineLicense(publicKey, response, savePath string, opts *OfflineOptions) (*OfflineLicense, error) {
	if savePath == "" {
		return nil, newErr(KindConfig, "savePath is required: where the app keeps its license file")
	}
	if err := requireProduct(opts); err != nil {
		return nil, err
	}
	token, err := readLicenseToken(response)
	if err != nil {
		return nil, err
	}
	data, err := signedOffline(publicKey, token)
	if err != nil {
		return nil, err
	}
	lic, err := checkOffline(data, opts)
	if err != nil {
		return nil, err
	}
	notRequested := codedErr(KindInvalidLicense, "not_requested", "This license file doesn't answer a request made on this computer (or it was already used). Make a new request code.")
	if _, ok := readOfflineState(opts.StateDir).Pending[lic.Nonce]; lic.Nonce == "" || !ok {
		return nil, notRequested
	}
	if lic.ActivateBy != 0 && time.Now().Unix() > lic.ActivateBy {
		return nil, codedErr(KindInvalidLicense, "activation_window", "This license file had to be put on the computer within 7 days of being made. Make a new request code.")
	}
	if dir := filepath.Dir(savePath); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	rnd := make([]byte, 4)
	_, _ = rand.Read(rnd)
	tmp := fmt.Sprintf("%s.%d.%s.tmp", savePath, os.Getpid(), hex.EncodeToString(rnd))
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	// The request is taken under the state's lock before the file goes in: of two copies
	// of the app with the same answer, one gets it. A file that can't be put in place
	// gives the request back.
	var made int64
	var took bool
	if err := updateOfflineState(opts.StateDir, func(s *offlineState) {
		if made, took = s.Pending[lic.Nonce]; took {
			delete(s.Pending, lic.Nonce)
			s.ReturnCode = ""
		}
	}); err != nil {
		_ = os.Remove(tmp)
		return nil, newErr(KindConfig, "the answer could not be recorded in %s: set LICERS_HWID_DIR to a folder the app can write", filepath.Dir(offlineStateFile(opts.StateDir)))
	}
	if !took {
		_ = os.Remove(tmp)
		return nil, notRequested
	}
	if err := replaceFile(tmp, savePath); err != nil {
		_ = updateOfflineState(opts.StateDir, func(s *offlineState) {
			if s.Pending == nil {
				s.Pending = map[string]int64{}
			}
			s.Pending[lic.Nonce] = made
		})
		return nil, err
	}
	return lic, nil
}

func returnable(publicKey, path string) (reply, map[string]any, error) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, nil, newErr(KindConfig, "pass the path of the license file to return: it is deleted")
	}
	token, err := readLicenseToken(path)
	if err != nil {
		return nil, nil, err
	}
	data, err := signedOffline(publicKey, token)
	if err != nil {
		return nil, nil, err
	}
	d := reply(data)
	if d.str("grant_id") == "" || d.str("license_id") == "" {
		return nil, nil, codedErr(KindInvalidLicense, "no_return", "This license file is older than return codes: ask the seller to free its place.")
	}
	var h any
	if hw := d.str("hwid"); hw != "" {
		h = hw
	}
	return d, map[string]any{"g": d.str("grant_id"), "l": d.str("license_id"), "h": h, "t": time.Now().Unix()}, nil
}

// CreateOfflineReturnCheck asks first whether the file may be given back.
// Nothing changes on this machine: the activate page answers the code. Refused
// (the seller's rules, or the key's limit): the customer keeps the file.
// Promised (for 7 days): call ReturnOfflineLicense.
func CreateOfflineReturnCheck(publicKey, path, activateURL, stateDir string) (*OfflineCode, error) {
	d, ask, err := returnable(publicKey, path)
	if err != nil {
		return nil, err
	}
	creditReport(ask, d, readOfflineState(stateDir))
	code := makeCode("LCQ1.", ask)
	return &OfflineCode{Code: code, URL: codeURL(activateURL, "x", code)}, nil
}

// PendingOfflineReturn is the code of the last ReturnOfflineLicense on this
// machine, or nil: show it again when the app was closed before the customer
// wrote it down. Kept until a new offline file is activated here.
func PendingOfflineReturn(activateURL, stateDir string) *OfflineCode {
	code := readOfflineState(stateDir).ReturnCode
	if !strings.HasPrefix(code, "LCX1.") {
		return nil
	}
	return &OfflineCode{Code: code, URL: codeURL(activateURL, "x", code)}
}

// ReturnOfflineLicense gives an offline file back: the file is deleted and this
// machine won't take it again; carry the return code to the activate page to
// free its device place for another computer. Works for files made since
// return codes came in (they carry a grant id). The signature is checked
// first, so a stray file is never deleted by mistake. A file that can't be
// deleted (in use, no permission) is refused on this machine all the same, so
// the code is still given, and kept (PendingOfflineReturn). The seller's rules
// can refuse a return: ask first with CreateOfflineReturnCheck. activateURL ""
// = DefaultActivateURL; stateDir "" = the device id's folder.
func ReturnOfflineLicense(publicKey, path, activateURL, stateDir string) (*OfflineCode, error) {
	d, ret, err := returnable(publicKey, path)
	if err != nil {
		return nil, err
	}
	grant, code := d.str("grant_id"), ""
	err = updateOfflineState(stateDir, func(s *offlineState) {
		// Counted under the lock: credits another copy spends right now are in it, or refused after it.
		creditReport(ret, d, *s)
		code = makeCode("LCX1.", ret)
		s.ReturnCode = code
		dropCounts(s, grant)
		out := []string{grant}
		for _, g := range s.Returned {
			if g != grant {
				out = append(out, g)
			}
		}
		if len(out) > 200 {
			out = out[:200]
		}
		s.Returned = out
	})
	if err != nil {
		return nil, newErr(KindConfig, "the return could not be saved in %s: set LICERS_HWID_DIR to a folder the app can write", filepath.Dir(offlineStateFile(stateDir)))
	}
	// From here this machine refuses the file, deleted or not: the customer must get the code.
	_ = os.Remove(path)
	return &OfflineCode{Code: code, URL: codeURL(activateURL, "x", code)}, nil
}

// ActivateURL is this client's page for request and return codes (the API
// address + /activate).
func (c *Client) ActivateURL() string { return strings.TrimRight(c.api, "/") + "/activate" }

// OfflineRequest is CreateOfflineRequest with this client's product, app
// version, device id and activate page filled in. opts may be nil.
func (c *Client) OfflineRequest(key string, opts *RequestOptions) (*OfflineCode, error) {
	o := RequestOptions{}
	if opts != nil {
		o = *opts
	}
	if o.ProductID == "" {
		o.ProductID = c.productID
	}
	if o.AppVersion == "" {
		o.AppVersion = c.appVersion
	}
	if o.HWID == "" {
		o.HWID = c.hwid
	}
	if o.ActivateURL == "" {
		o.ActivateURL = c.ActivateURL()
	}
	return CreateOfflineRequest(key, &o)
}

func (c *Client) offlineOpts(opts *OfflineOptions) *OfflineOptions {
	o := OfflineOptions{}
	if opts != nil {
		o = *opts
	}
	if o.ProductID == "" {
		o.ProductID = c.productID
	}
	if o.HWID == "" {
		o.HWID = c.hwid
	}
	return &o
}

func (c *Client) publicKeyB64() string {
	return base64.StdEncoding.EncodeToString(ed25519.PublicKey(c.key))
}

// OfflineRenewal is CreateOfflineRenewal for the saved file at path, with this
// client's app version and activate page filled in. opts may be nil.
func (c *Client) OfflineRenewal(path string, opts *RenewalOptions) (*OfflineCode, error) {
	o := RenewalOptions{}
	if opts != nil {
		o = *opts
	}
	if o.AppVersion == "" {
		o.AppVersion = c.appVersion
	}
	if o.ActivateURL == "" {
		o.ActivateURL = c.ActivateURL()
	}
	return CreateOfflineRenewal(c.publicKeyB64(), path, &o)
}

// UseOfflineCredits spends amount of the saved file's offline credits (see the
// package function), with this client's product and device id.
func (c *Client) UseOfflineCredits(path string, amount int64, opts *OfflineOptions) (*OfflineCredits, error) {
	return UseOfflineCredits(c.publicKeyB64(), path, amount, c.offlineOpts(opts))
}

// ActivateOffline takes the answer to OfflineRequest or OfflineRenewal and saves it to savePath.
func (c *Client) ActivateOffline(response, savePath string, opts *OfflineOptions) (*OfflineLicense, error) {
	return ActivateOfflineLicense(c.publicKeyB64(), response, savePath, c.offlineOpts(opts))
}

// CheckOffline checks the saved offline file at start-up (no network).
func (c *Client) CheckOffline(path string, opts *OfflineOptions) (*OfflineLicense, error) {
	return VerifyOfflineLicense(c.publicKeyB64(), path, c.offlineOpts(opts))
}

// ReturnOffline deletes the offline file and gives the return code for this client's activate page.
func (c *Client) ReturnOffline(path, stateDir string) (*OfflineCode, error) {
	return ReturnOfflineLicense(c.publicKeyB64(), path, c.ActivateURL(), stateDir)
}

// OfflineReturnCheck asks first whether the saved offline file may be given
// back: a code for this client's activate page. The file stays; ReturnOffline
// is for after a yes.
func (c *Client) OfflineReturnCheck(path, stateDir string) (*OfflineCode, error) {
	return CreateOfflineReturnCheck(c.publicKeyB64(), path, c.ActivateURL(), stateDir)
}

// PendingReturn is this machine's last return code, or nil.
func (c *Client) PendingReturn(stateDir string) *OfflineCode {
	return PendingOfflineReturn(c.ActivateURL(), stateDir)
}
