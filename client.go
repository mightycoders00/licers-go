package licers

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Version is this SDK's version. The server records it (from the User-Agent)
// for Analytics and SDK Health.
const Version = "1.2.0"

// DefaultAPI is the hosted Licers service.
const DefaultAPI = "https://licers.com"

// Replies larger than this are refused; real ones are a few KB.
const maxReply = 4 << 20

// Options configures a Client. The zero value works.
type Options struct {
	// APIURL is the license server. Default https://licers.com.
	APIURL string
	// ProductID pins your product: correctly signed keys for your other
	// products are refused with ErrProductMismatch. One keypair signs for the
	// whole account, so set it if you sell more than one product.
	ProductID string
	// AppVersion is your app's version ("2.4.1"), shown in Analytics.
	AppVersion string
	// HWID replaces the device id from HWID().
	HWID string
	// Timeout per request. Default 5 s.
	Timeout time.Duration
	// HTTPClient to use instead of a fresh one (for proxies, custom TLS...).
	// It is copied, and the copy never follows redirects: the request body
	// carries the license key.
	HTTPClient *http.Client
	// OnNotice receives the server's signed "please upgrade the SDK" message,
	// once per process. nil prints it to stderr (set LICERS_NO_NOTICE to silence).
	OnNotice func(text string)
	// LocalServer: APIURL is a customer's own Licers License Server. Only then
	// is an answer signed by a license server's key accepted, and only for
	// Validate, Lease and Heartbeat: usage credits, remote variables and update
	// checks always need your account's signature.
	LocalServer bool
}

// Client verifies license keys against a Licers server. Every answer it
// relies on is Ed25519-signed with your account key and checked here, with a
// fresh nonce per call, so a fake or replayed server response is refused.
// A Client is safe for concurrent use.
type Client struct {
	key        ed25519.PublicKey
	api        string
	productID  string
	appVersion string
	hwid       string
	http       *http.Client
	onNotice   func(string)
	local      bool
	filesMu    sync.Mutex
	files      map[string]*serverFile
}

// New returns a client for your account's public key (Dashboard → Integration).
// opts may be nil.
func New(publicKey string, opts *Options) (*Client, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil {
		return nil, newErr(KindConfig, "publicKey is not base64")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, newErr(KindConfig, "publicKey must be the 32-byte Ed25519 key from the dashboard")
	}
	if opts == nil {
		opts = &Options{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var hc http.Client
	if opts.HTTPClient != nil {
		hc = *opts.HTTPClient
		if hc.Timeout == 0 {
			hc.Timeout = timeout
		}
	} else {
		hc = http.Client{Timeout: timeout}
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	api := opts.APIURL
	if api == "" {
		api = DefaultAPI
	}
	return &Client{
		key:        ed25519.PublicKey(raw),
		api:        strings.TrimRight(api, "/"),
		productID:  opts.ProductID,
		appVersion: truncateRunes(opts.AppVersion, 40),
		hwid:       opts.HWID,
		http:       &hc,
		onNotice:   opts.OnNotice,
		local:      opts.LocalServer,
		files:      map[string]*serverFile{},
	}, nil
}

// Usage is a key's credit balance, from a signed answer.
type Usage struct {
	Used int64
	// Limit is nil when there is no cap.
	Limit *int64
	// Reset is "" (one-time pack), "daily" or "monthly".
	Reset    string
	ResetsAt string
	// Spent is what this call spent (0 for a read).
	Spent int64
}

// Remaining credits, or nil when there is no cap.
func (u Usage) Remaining() *int64 {
	if u.Limit == nil {
		return nil
	}
	r := *u.Limit - u.Used
	if r < 0 {
		r = 0
	}
	return &r
}

// ValidationResult is the outcome of Client.Validate.
type ValidationResult struct {
	Valid     bool
	ProductID string
	// ExpiresAt is an ISO 8601 date, or "" for a lifetime key.
	ExpiresAt string
	// Features are the signed entitlements, e.g. {"pro": true}. Numbers are
	// json.Number; FeatureInt reads them.
	Features map[string]any
	// Usage is the credit balance for usage-based keys (signature-checked).
	Usage *Usage
	// Error is the server's reason when not valid ("License has expired").
	Error string
	// Notice is a signed SDK-upgrade message for you, the developer.
	Notice string
	// SignedOut is true when the key was a sign-in token that stopped working
	// (signed out, or the license ended): forget it and sign in again.
	SignedOut bool
}

// Feature returns an entitlement, or nil.
func (r *ValidationResult) Feature(name string) any { return r.Features[name] }

// FeatureBool is true only when the entitlement is JSON true.
func (r *ValidationResult) FeatureBool(name string) bool { return featureBool(r.Features, name) }

// FeatureInt returns an integer entitlement.
func (r *ValidationResult) FeatureInt(name string) (int64, bool) { return featureInt(r.Features, name) }

// FeatureString returns a string entitlement.
func (r *ValidationResult) FeatureString(name string) (string, bool) {
	s, ok := r.Features[name].(string)
	return s, ok
}

func featureBool(m map[string]any, name string) bool { b, ok := m[name].(bool); return ok && b }

func featureInt(m map[string]any, name string) (int64, bool) {
	n, ok := m[name].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

// Lease is a reserved floating seat (see StartSession for the managed form).
type Lease struct {
	LeaseID   string
	ProductID string
	ExpiresAt string
	// Interval is the server's suggested heartbeat interval, in seconds.
	Interval  int64
	SeatsUsed int64
	SeatsMax  int64
	// NotAfter: from a license server, when its server file ends. No seat lasts beyond it.
	NotAfter string
}

// HeartbeatState is the outcome of one heartbeat.
type HeartbeatState int

const (
	// Held: the server confirmed (signed) that the seat is still ours.
	Held HeartbeatState = iota
	// Lost: the server ended the session, or answered with something unsigned.
	Lost
	// Unconfirmed: the server could not be reached. Never extend a seat on this alone.
	Unconfirmed
)

func (s HeartbeatState) String() string {
	return [...]string{"held", "lost", "unconfirmed"}[s]
}

// UpdateInfo is the outcome of Client.CheckUpdate.
type UpdateInfo struct {
	UpdateAvailable bool
	Version         string
	Channel         string
	ProductID       string
	Filename        string
	Size            int64
	// DownloadURL is NOT covered by the signature: check it is HTTPS on a host
	// you expect, and verify the file against a hash you ship.
	DownloadURL string
	// Notes are NOT covered by the signature.
	Notes string
}

// ---- plumbing -----------------------------------------------------------------

type reply map[string]any

func newNonce() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("licers: no OS random number generator: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// part mirrors the server's sigPart(): null -> "", booleans -> "1"/"0",
// numbers exactly as sent.
func part(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case bool:
		if x {
			return "1"
		}
		return "0"
	case string:
		return x
	case json.Number:
		return x.String()
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func (d reply) str(k string) string { s, _ := d[k].(string); return s }

// integer reads a JSON integer field; floats and strings don't count.
func (d reply) integer(k string) (int64, bool) {
	n, ok := d[k].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

func (d reply) intField(k string) (int64, error) {
	v, ok := d.integer(k)
	if !ok {
		return 0, newErr(KindProtocol, "Server sent a malformed numeric field: %s", k)
	}
	return v, nil
}

func (d reply) object(k string) reply { m, _ := d[k].(map[string]any); return m }

func decodeJSON(b []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func (c *Client) device() string {
	if c.hwid != "" {
		return c.hwid
	}
	return HWID()
}

func (c *Client) verify(message string, sig any) bool { return verifyWith(c.key, message, sig) }

func verifyWith(key ed25519.PublicKey, message string, sig any) bool {
	s, ok := sig.(string)
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return false
	}
	// crypto/ed25519 refuses non-canonical S, so signatures can't be re-shaped.
	return ed25519.Verify(key, []byte(message), raw)
}

func (c *Client) post(ctx context.Context, path string, body map[string]any) (int, reply, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, nil, newErr(KindConfig, "Could not encode the request: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+path, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, newErr(KindConfig, "Bad api_url: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "licers-go/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, &Error{Kind: KindNetwork, Message: "Could not reach the license server: " + err.Error(), Err: err}
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	if status >= 500 {
		return status, nil, &Error{Kind: KindServer, Status: status, Message: fmt.Sprintf("The license server had an error (HTTP %d)", status)}
	}
	if status >= 300 && status < 400 {
		return status, nil, &Error{Kind: KindProtocol, Status: status, Message: fmt.Sprintf("The license server answered with a redirect (HTTP %d), which is never followed. Check APIURL.", status)}
	}
	text, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return status, nil, &Error{Kind: KindNetwork, Message: "Reading the reply failed: " + err.Error(), Err: err}
	}
	if len(text) > maxReply {
		return status, nil, newErr(KindProtocol, "Server sent an oversized response (HTTP %d)", status)
	}
	if len(bytes.TrimSpace(text)) == 0 {
		return status, reply{}, nil
	}
	var v any
	if err := decodeJSON(text, &v); err != nil {
		return status, nil, newErr(KindProtocol, "Server sent a response that is not JSON (HTTP %d) — a proxy or captive portal may be intercepting the connection", status)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return status, nil, newErr(KindProtocol, "Server sent an unexpected response body (HTTP %d)", status)
	}
	return status, m, nil
}

func (c *Client) checkProduct(actual any) error {
	if c.productID == "" {
		return nil
	}
	got, _ := actual.(string)
	if got != c.productID {
		return productMismatch(c.productID, got)
	}
	return nil
}

// verifySigned checks parts|issued_at against the signature, then the nonce. Fails closed.
// fromServer: a local license server may answer this (Lease, Heartbeat).
func (c *Client) verifySigned(d reply, parts []any, n, what string, fromServer bool) error {
	if _, ok := d["signature"].(string); !ok {
		return newErr(KindSignature, "%s response was not signed — refusing to trust it", what)
	}
	issued, ok := d.integer("issued_at")
	if !ok {
		return newErr(KindSignature, "%s response has no usable timestamp", what)
	}
	msg := make([]string, 0, len(parts)+1)
	for _, p := range parts {
		msg = append(msg, part(p))
	}
	msg = append(msg, strconv.FormatInt(issued, 10))
	key, _, err := c.answerKey(d, fromServer)
	if err != nil {
		return err
	}
	if !verifyWith(key, strings.Join(msg, "|"), d["signature"]) {
		return newErr(KindSignature, "%s signature verification failed — response may be forged", what)
	}
	if d.str("nonce") != n {
		return newErr(KindSignature, "%s nonce mismatch — possible replay", what)
	}
	return nil
}

func decodeSigned(b64, what string) (map[string]any, error) {
	if b64 == "" {
		return map[string]any{}, nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, newErr(KindSignature, "Signed %s could not be decoded", what)
	}
	var v any
	if err := decodeJSON(raw, &v); err != nil {
		return nil, newErr(KindSignature, "Signed %s could not be decoded", what)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, newErr(KindSignature, "Signed %s were not an object", what)
	}
	return m, nil
}

func errorOr(d reply, fallback string) string {
	if s := d.str("error"); s != "" {
		return s
	}
	return fallback
}

var (
	noticesMu sync.Mutex
	notices   = map[string]bool{}
)

// ---- validation ---------------------------------------------------------------

// Validate checks a key online and activates this device on it. A refused key
// is a result with Valid == false and a nil error. A forged or replayed answer
// is ErrSignature; no network is ErrNetwork.
func (c *Client) Validate(ctx context.Context, key string) (*ValidationResult, error) {
	hwid := c.device()
	n := newNonce()
	deviceName, _ := os.Hostname()
	body := keyBody(key, map[string]any{"hwid": hwid, "nonce": n, "device_name": deviceName, "platform": platformString()})
	if c.productID != "" {
		body["product_id"] = c.productID
	}
	if c.appVersion != "" {
		body["app_version"] = c.appVersion
	}
	status, d, err := c.post(ctx, "/api/v1/validate", body)
	if err != nil {
		return nil, err
	}
	if status != 200 || d["valid"] != true {
		return &ValidationResult{Features: map[string]any{}, Error: errorOr(d, "License is not valid"), SignedOut: d["signed_out"] == true}, nil
	}
	// Entitlements come from the SIGNED base64 copy, never the plaintext field.
	fb64 := d.str("features_b64")
	if _, ok := d["signature"].(string); !ok {
		return nil, newErr(KindSignature, "Response was not signed — refusing to trust it")
	}
	issued, ok := d.integer("issued_at")
	if !ok {
		return nil, newErr(KindSignature, "Response has no usable timestamp")
	}
	akey, file, err := c.answerKey(d, true)
	if err != nil {
		var le *Error
		if errors.As(err, &le) && le.Kind == KindInvalidLicense {
			return &ValidationResult{Features: map[string]any{}, Error: le.Message}, nil
		}
		return nil, err
	}
	product := part(d["product_id"])
	msg := fmt.Sprintf("pylicense.v2|%s|%s|%s|%s|%d|%s", product, hwid, d.str("expires_at"), n, issued, fb64)
	if !verifyWith(akey, msg, d["signature"]) {
		return nil, newErr(KindSignature, "Signature verification failed — response may be forged")
	}
	if d.str("nonce") != n {
		return nil, newErr(KindSignature, "Nonce mismatch — possible replay")
	}
	features, err := decodeSigned(fb64, "entitlements")
	if err != nil {
		return nil, err
	}
	if err := c.checkProduct(d["product_id"]); err != nil {
		return nil, err
	}
	if file != nil {
		// From a license server, the file decides entitlements and end date.
		features = make(map[string]any, len(file.features))
		for k, v := range file.features {
			features[k] = v
		}
		return &ValidationResult{Valid: true, ProductID: product, ExpiresAt: isoDate(file.expiresAt), Features: features}, nil
	}
	return &ValidationResult{
		Valid: true, ProductID: product, ExpiresAt: d.str("expires_at"), Features: features,
		Usage:  c.validateUsage(d, product, hwid, n, issued),
		Notice: c.notice(d, n, issued),
	}, nil
}

// notice returns the signed upgrade notice; a forged one is ignored, never fatal.
func (c *Client) notice(d reply, n string, issued int64) string {
	text := d.str("notice")
	if text == "" {
		return ""
	}
	msg := strings.Join([]string{"pylicense.notice.v1", text, part(d["notice_min_version"]), n, strconv.FormatInt(issued, 10)}, "|")
	if !c.verify(msg, d["notice_sig"]) {
		return ""
	}
	text = truncateRunes(text, 300)
	noticesMu.Lock()
	first := !notices[text]
	notices[text] = true
	noticesMu.Unlock()
	if first {
		switch {
		case c.onNotice != nil:
			c.onNotice(text)
		case os.Getenv("LICERS_NO_NOTICE") == "":
			fmt.Fprintf(os.Stderr, "[licers] %s\n", text)
		}
	}
	return text
}

func (c *Client) validateUsage(d reply, product, hwid, n string, issued int64) *Usage {
	u := d.object("usage")
	if u == nil {
		return nil
	}
	used, ok := u.integer("used")
	if !ok {
		return nil
	}
	var limit *int64
	limitPart := ""
	if v, present := u["limit"]; present && v != nil {
		l, ok := u.integer("limit")
		if !ok {
			return nil
		}
		limit, limitPart = &l, strconv.FormatInt(l, 10)
	}
	msg := fmt.Sprintf("pylicense.usage.v1|%s|%s|0|%d|%s|%s|%d", product, hwid, used, limitPart, n, issued)
	if !c.verify(msg, d["usage_sig"]) {
		return nil
	}
	return &Usage{Used: used, Limit: limit, Reset: u.str("reset"), ResetsAt: u.str("resets_at")}
}

// ---- usage credits ------------------------------------------------------------

// RecordUsage spends amount credits, all or nothing; ErrUsageExceeded when there
// aren't enough. The device must have been validated first. Never retried: a
// network failure can come after the server took the credits.
func (c *Client) RecordUsage(ctx context.Context, key string, amount uint32) (*Usage, error) {
	hwid := c.device()
	n := newNonce()
	status, d, err := c.post(ctx, "/api/v1/usage", keyBody(key, map[string]any{"hwid": hwid, "amount": amount, "nonce": n}))
	if err != nil {
		return nil, err
	}
	if status != 200 {
		message := errorOr(d, "Usage could not be recorded")
		if d.str("code") == "usage_exceeded" {
			e := &Error{Kind: KindUsageExceeded, Status: status, Message: message}
			if u := d.object("usage"); u != nil {
				r := &Usage{}
				r.Used, _ = u.integer("used")
				if l, ok := u.integer("limit"); ok {
					r.Limit = &l
				}
				e.Reported = r
			}
			return nil, e
		}
		return nil, refusal(status, d, message)
	}
	used, err := d.intField("used")
	if err != nil {
		return nil, err
	}
	var limit *int64
	var limitPart any
	if v, present := d["limit"]; present && v != nil {
		l, err := d.intField("limit")
		if err != nil {
			return nil, err
		}
		limit, limitPart = &l, l
	}
	got, err := d.intField("amount")
	if err != nil {
		return nil, err
	}
	if got != int64(amount) {
		return nil, newErr(KindSignature, "Usage response is for a different amount — refusing to trust it")
	}
	if err := c.verifySigned(d, []any{"pylicense.usage.v1", d["product_id"], hwid, amount, used, limitPart, n}, n, "Usage", false); err != nil {
		return nil, err
	}
	if err := c.checkProduct(d["product_id"]); err != nil {
		return nil, err
	}
	return &Usage{Used: used, Limit: limit, Reset: d.str("reset"), ResetsAt: d.str("resets_at"), Spent: int64(amount)}, nil
}

// GetUsage reads the balance without spending anything.
func (c *Client) GetUsage(ctx context.Context, key string) (*Usage, error) {
	return c.RecordUsage(ctx, key, 0)
}

// ---- remote variables -----------------------------------------------------------

// GetVariables returns every remote variable this key may see (signature-checked).
func (c *Client) GetVariables(ctx context.Context, key string) (map[string]string, error) {
	return c.variables(ctx, key, nil)
}

// GetVariable returns one remote variable; ok is false when it isn't set for this key.
func (c *Client) GetVariable(ctx context.Context, key, name string) (value string, ok bool, err error) {
	vars, err := c.variables(ctx, key, []string{name})
	if err != nil {
		return "", false, err
	}
	value, ok = vars[name]
	return value, ok, nil
}

func (c *Client) variables(ctx context.Context, key string, names []string) (map[string]string, error) {
	hwid := c.device()
	n := newNonce()
	body := keyBody(key, map[string]any{"hwid": hwid, "nonce": n})
	if names != nil {
		body["names"] = names
	}
	status, d, err := c.post(ctx, "/api/v1/variables", body)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, refusal(status, d, "Variables could not be fetched")
	}
	vb64 := d.str("vars_b64")
	if err := c.verifySigned(d, []any{"pylicense.vars.v1", d["product_id"], hwid, vb64, n}, n, "Variables", false); err != nil {
		return nil, err
	}
	if err := c.checkProduct(d["product_id"]); err != nil {
		return nil, err
	}
	m, err := decodeSigned(vb64, "variables")
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = part(v)
	}
	return out, nil
}

// ---- floating seats -------------------------------------------------------------

// Lease reserves a concurrent seat; ErrSeatUnavailable when every seat is taken.
// Most apps want StartSession, which also heartbeats and releases it.
func (c *Client) Lease(ctx context.Context, key string) (*Lease, error) {
	// The server caps hwid at 200 characters before signing; cap it the same way.
	hwid := truncateRunes(c.device(), 200)
	n := newNonce()
	body := keyBody(key, map[string]any{"hwid": hwid, "nonce": n})
	if c.productID != "" {
		body["product_id"] = c.productID
	}
	status, d, err := c.post(ctx, "/api/v1/lease", body)
	if err != nil {
		return nil, err
	}
	if status == 409 {
		return nil, &Error{Kind: KindSeatUnavailable, Status: status, Message: errorOr(d, "All concurrent sessions are in use")}
	}
	if status != 200 {
		return nil, refusal(status, d, "Could not acquire a seat")
	}
	seats := d.object("seats")
	if err := c.verifySigned(d, []any{"pylicense.lease.v1", d["product_id"], hwid, d["lease_id"], d["expires_at"], n, seats["used"], seats["max"]}, n, "Lease", true); err != nil {
		return nil, err
	}
	notAfter := ""
	if _, file, err := c.answerKey(d, true); err != nil {
		return nil, err
	} else if file != nil {
		if m, ok := seats.integer("max"); !ok || m > file.seats {
			return nil, newErr(KindSignature, "The license server claims more seats than its file allows")
		}
		notAfter = isoDate(file.expiresAt)
	}
	if err := c.checkProduct(d["product_id"]); err != nil {
		return nil, err
	}
	interval, ok := d.integer("interval")
	if !ok || interval <= 0 {
		interval = 60
	}
	used, _ := seats.integer("used")
	seatsMax, _ := seats.integer("max")
	return &Lease{LeaseID: d.str("lease_id"), ProductID: d.str("product_id"), ExpiresAt: d.str("expires_at"), Interval: interval, SeatsUsed: used, SeatsMax: seatsMax, NotAfter: notAfter}, nil
}

// Heartbeat renews a seat once. Unconfirmed (server unreachable) must never
// extend a seat on its own. expiresAt is the signed new expiry when Held.
func (c *Client) Heartbeat(ctx context.Context, leaseID string) (state HeartbeatState, expiresAt string) {
	n := newNonce()
	status, d, err := c.post(ctx, "/api/v1/heartbeat", map[string]any{"lease_id": leaseID, "nonce": n})
	if err != nil {
		return Unconfirmed, ""
	}
	if status == 429 {
		return Unconfirmed, ""
	}
	if status != 200 {
		return Lost, ""
	}
	if c.verifySigned(d, []any{"pylicense.heartbeat.v1", leaseID, d["expires_at"], n}, n, "Heartbeat", true) != nil {
		return Lost, ""
	}
	exp := d.str("expires_at")
	// From a license server: never past the end of its signed file.
	if _, file, err := c.answerKey(d, true); err == nil && file != nil {
		if t, perr := time.Parse(time.RFC3339Nano, exp); perr != nil || t.Unix() > file.expiresAt {
			exp = isoDate(file.expiresAt)
		}
	}
	return Held, exp
}

// Release frees a seat. Idempotent; network errors are ignored.
func (c *Client) Release(ctx context.Context, leaseID string) {
	_, _, _ = c.post(ctx, "/api/v1/release", map[string]any{"lease_id": leaseID})
}

// ---- updates --------------------------------------------------------------------

// CheckUpdate asks whether a newer build is out. The answer is signed,
// including "no update"; DownloadURL and Notes are not. channel "" = "stable".
func (c *Client) CheckUpdate(ctx context.Context, key, currentVersion, channel string) (*UpdateInfo, error) {
	if channel == "" {
		channel = "stable"
	}
	n := newNonce()
	status, d, err := c.post(ctx, "/api/v1/update", keyBody(key, map[string]any{"current_version": currentVersion, "channel": channel, "nonce": n}))
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, refusal(status, d, "Update check failed")
	}
	var size int64
	if v, present := d["size"]; present && v != nil {
		if size, err = d.intField("size"); err != nil {
			return nil, err
		}
	}
	if err := c.verifySigned(d, []any{"pylicense.update.v1", d["product_id"], channel, d["update_available"], d["version"], d["filename"], size, n}, n, "Update check", false); err != nil {
		return nil, err
	}
	if err := c.checkProduct(d["product_id"]); err != nil {
		return nil, err
	}
	available, _ := d["update_available"].(bool)
	return &UpdateInfo{
		UpdateAvailable: available, Version: d.str("version"), Channel: channel, ProductID: d.str("product_id"),
		Filename: d.str("filename"), Size: size, DownloadURL: d.str("download_url"), Notes: d.str("notes"),
	}, nil
}

// ---- helpers ----------------------------------------------------------------------

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

func platformString() string {
	osName := map[string]string{"windows": "Windows", "darwin": "Darwin", "linux": "Linux"}[runtime.GOOS]
	if osName == "" {
		osName = runtime.GOOS
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "386": "x86"}[runtime.GOARCH]
	if arch == "" {
		arch = runtime.GOARCH
	}
	return osName + " " + arch
}
