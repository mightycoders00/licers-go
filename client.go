package licers

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Version is this SDK's version. The server records it (from the User-Agent)
// for Analytics and SDK Health.
var opIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,64}$`)

// Version is this SDK's version, sent in the User-Agent.
const Version = "2.2.0"

// DefaultAPI is the hosted Licers service.
const DefaultAPI = "https://licers.com"

// Replies larger than this are refused; real ones are a few KB.
const maxReply = 1 << 20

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
	// Ids of seat checkouts whose answer never came, per key and device: the next Lease
	// sends the same id, so the server doesn't hold the seat a second time.
	seatMu   sync.Mutex
	seatAsks map[string][]string
}

func (c *Client) takeSeatAsk(who string) string {
	c.seatMu.Lock()
	defer c.seatMu.Unlock()
	if l := c.seatAsks[who]; len(l) > 0 {
		c.seatAsks[who] = l[:len(l)-1]
		return l[len(l)-1]
	}
	return newNonce() + newNonce()
}

func (c *Client) keepSeatAsk(who, ask string) {
	c.seatMu.Lock()
	defer c.seatMu.Unlock()
	if c.seatAsks == nil {
		c.seatAsks = map[string][]string{}
	}
	c.seatAsks[who] = append(c.seatAsks[who], ask)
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
		api:        safeAPI(strings.TrimRight(api, "/"), opts.LocalServer),
		productID:  opts.ProductID,
		appVersion: truncateRunes(opts.AppVersion, 60),
		hwid:       opts.HWID,
		http:       &hc,
		onNotice:   opts.OnNotice,
		local:      opts.LocalServer,
		files:      map[string]*serverFile{},
	}, nil
}

var warnHTTP sync.Once

// safeAPI is the address calls go to. Licers itself is always reached over https;
// any other plain http address works, with one warning, unless it is this computer or
// a license server on the customer's own network (Options.LocalServer).
func safeAPI(api string, local bool) string {
	if len(api) < 7 || !strings.EqualFold(api[:7], "http://") {
		return api
	}
	host, rest := api[7:], ""
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host, rest = host[:i], host[i:]
	}
	name := strings.ToLower(host)
	if i := strings.LastIndex(name, ":"); i >= 0 && !strings.HasSuffix(name, "]") {
		name = name[:i]
	}
	if name == "licers.com" || strings.HasSuffix(name, ".licers.com") {
		return "https://" + strings.TrimSuffix(strings.ToLower(host), ":80") + rest
	}
	if !local && name != "localhost" && !strings.HasPrefix(name, "127.") && name != "[::1]" && os.Getenv("LICERS_NO_NOTICE") == "" {
		warnHTTP.Do(func() {
			fmt.Fprintf(os.Stderr, "[licers] APIURL http://%s is not encrypted: anyone on the network can read the license key. Use https://. A later version will refuse this address (a license server on your own network is fine: Options.LocalServer).\n", name)
		})
	}
	return api
}

// Usage is a key's credit balance, from a signed answer.
type Usage struct {
	// Used is the credits used: in this period for credits that refill, else in total.
	Used int64
	// Limit is nil when there is no cap.
	Limit *int64
	// Reset is "" (one-time pack), "daily" or "monthly".
	Reset string
	// ResetsAt is when the count next goes back to 0 (ISO 8601), for credits that refill.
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
	// Valid is true when the key may be used. Check it first.
	Valid bool
	// ProductID is the product the key belongs to, from the signed answer.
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
	// LeaseID is the seat's id, for Heartbeat and Release.
	LeaseID string
	// ProductID is the product the key belongs to.
	ProductID string
	// ExpiresAt is when the seat ends unless a heartbeat extends it (ISO 8601, signed).
	ExpiresAt string
	// Interval is the server's suggested heartbeat interval, in seconds.
	Interval int64
	// SeatsUsed is how many seats of this key are in use, this one included.
	SeatsUsed int64
	// SeatsMax is how many seats the key allows at once.
	SeatsMax int64
	// NotAfter: from a license server, when its server file ends. No seat lasts beyond it.
	NotAfter string
	// left: the time the seat has, by the server's own clock (nil when unknown).
	left *time.Duration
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

// String gives "held", "lost" or "unconfirmed".
func (s HeartbeatState) String() string {
	return [...]string{"held", "lost", "unconfirmed"}[s]
}

// RemoteVariables is the outcome of Client.ReadVariables.
type RemoteVariables struct {
	// Values are the variables this key may see, by name. Signed.
	Values map[string]string
	// Unreadable names variables that are set, but that the server could not read: they
	// are missing from Values. NOT covered by the signature: for a message or your log,
	// not for a decision.
	Unreadable []string
}

// UpdateInfo is the outcome of Client.CheckUpdate.
type UpdateInfo struct {
	// UpdateAvailable is true when a newer version than yours is published on this channel.
	UpdateAvailable bool
	// Version is the newest version, or "" when the channel has no release.
	Version string
	// Channel is "stable" or "beta".
	Channel string
	// ProductID is the product the key belongs to.
	ProductID string
	// Filename is the release file's name, or "".
	Filename string
	// Size is the release file's size in bytes (0 when there is no release).
	Size int64
	// SHA256 is the file's SHA-256 (hex), signed; "" when the seller gave none.
	// Check a download with VerifyDownload before running it.
	SHA256 string
	// DownloadURL is NOT covered by the signature: check it is HTTPS on a host
	// you expect, then VerifyDownload the file.
	DownloadURL string
	// Notes are NOT covered by the signature.
	Notes string
	// UpdatesEnded is true when a newer version exists but the key's end date has
	// passed: a key with perpetual fallback keeps its versions, and renewing it
	// brings updates back. NOT covered by the signature.
	UpdatesEnded bool
	// UpdatesUntil is when the key's updates ended (ISO 8601) with UpdatesEnded, else "".
	UpdatesUntil string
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
	// Exactly one JSON value: anything after it (even a second object) is refused.
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func (c *Client) device() string { return deviceID(c.hwid) }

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
	if status == 429 {
		// Throttled is not refused: a busy server must not tell a paying
		// customer the key is invalid. Matches ErrNetwork (retry, grace).
		ra, _ := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After")))
		if ra < 0 {
			ra = 0
		}
		// The seller's quota text, when that is the reason, is kept (Code "quota_exceeded").
		if q, _ := quotaRefusal(resp.Body); q != "" {
			return status, nil, &Error{Kind: KindRateLimited, Status: status, RetryAfter: ra, Code: "quota_exceeded", Message: q}
		}
		return status, nil, &Error{Kind: KindRateLimited, Status: status, RetryAfter: ra, Message: "The license server is busy (HTTP 429). Try again shortly."}
	}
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
	// A 200 always carries a body: an empty one is a cut-off answer, not a verdict.
	if len(bytes.TrimSpace(text)) == 0 {
		if status == 200 {
			return status, nil, newErr(KindProtocol, "The license server sent an empty answer (HTTP 200)")
		}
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
	return c.RecordUsageOp(ctx, key, amount, "")
}

// RecordUsageOp is RecordUsage with an operation id (8-64 letters, digits or
// . _ : -). Send the same id again after a network error: the server charges
// the operation once and answers the retry with the first result.
func (c *Client) RecordUsageOp(ctx context.Context, key string, amount uint32, opID string) (*Usage, error) {
	if opID != "" && !opIDPattern.MatchString(opID) {
		return nil, newErr(KindConfig, "opID must be 8-64 letters, digits or . _ : -")
	}
	hwid := c.device()
	n := newNonce()
	body := map[string]any{"hwid": hwid, "amount": amount, "nonce": n}
	if opID != "" {
		body["op_id"] = opID
	}
	status, d, err := c.post(ctx, "/api/v1/usage", c.pin(keyBody(key, body)))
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
	spent := int64(amount)
	if dup, _ := d["duplicate"].(bool); dup {
		spent = 0 // a retry with the same opID: charged by the earlier call
	}
	return &Usage{Used: used, Limit: limit, Reset: d.str("reset"), ResetsAt: d.str("resets_at"), Spent: spent}, nil
}

// GetUsage reads the balance without spending anything.
func (c *Client) GetUsage(ctx context.Context, key string) (*Usage, error) {
	return c.RecordUsage(ctx, key, 0)
}

// ---- remote variables -----------------------------------------------------------

// GetVariables returns every remote variable this key may see (signature-checked). One
// that is set but could not be read is missing, the same as one that was never set:
// ReadVariables names it.
func (c *Client) GetVariables(ctx context.Context, key string) (map[string]string, error) {
	v, err := c.variables(ctx, key, nil)
	if err != nil {
		return nil, err
	}
	return v.Values, nil
}

// ReadVariables is GetVariables, and says which variables are set but could not be read.
func (c *Client) ReadVariables(ctx context.Context, key string) (*RemoteVariables, error) {
	return c.variables(ctx, key, nil)
}

// GetVariable returns one remote variable; ok is false when it isn't set for this key.
func (c *Client) GetVariable(ctx context.Context, key, name string) (value string, ok bool, err error) {
	vars, err := c.variables(ctx, key, []string{name})
	if err != nil {
		return "", false, err
	}
	value, ok = vars.Values[name]
	return value, ok, nil
}

func (c *Client) variables(ctx context.Context, key string, names []string) (*RemoteVariables, error) {
	hwid := c.device()
	n := newNonce()
	body := c.pin(keyBody(key, map[string]any{"hwid": hwid, "nonce": n}))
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
	var unreadable []string
	if l, ok := d["unreadable"].([]any); ok {
		for _, n := range l {
			unreadable = append(unreadable, part(n))
		}
	}
	return &RemoteVariables{Values: out, Unreadable: unreadable}, nil
}

// ---- floating seats -------------------------------------------------------------

// pin names this app's product in a request, so the server refuses a key for
// another product before it spends, binds or answers anything.
func (c *Client) pin(body map[string]any) map[string]any {
	if c.productID != "" {
		body["product_id"] = c.productID
	}
	return body
}

// Lease reserves a concurrent seat; ErrSeatUnavailable when every seat is taken.
// Most apps want StartSession, which also heartbeats and releases it.
func (c *Client) Lease(ctx context.Context, key string) (*Lease, error) {
	// The same 256 characters the server takes everywhere: the device that was bound.
	hwid := c.device()
	n := newNonce()
	who := key + "\n" + hwid
	ask := c.takeSeatAsk(who)
	settled := false // whether the server's word on this checkout is known
	defer func() {
		if !settled {
			c.keepSeatAsk(who, ask)
		}
	}()
	body := keyBody(key, map[string]any{"hwid": hwid, "nonce": n, "request_id": ask, "platform": platformString()})
	if c.productID != "" {
		body["product_id"] = c.productID
	}
	status, d, err := c.post(ctx, "/api/v1/lease", body)
	if err != nil {
		return nil, err
	}
	settled = status >= 400 && status < 500 && d.str("error") != ""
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
	settled = true
	return &Lease{LeaseID: d.str("lease_id"), ProductID: d.str("product_id"), ExpiresAt: d.str("expires_at"), Interval: interval, SeatsUsed: used, SeatsMax: seatsMax, NotAfter: notAfter, left: timeLeft(d, d.str("expires_at"))}, nil
}

// timeLeft is how long a seat has by the server's own clock: its signed end
// minus its signed issued_at (both checked before this runs). Sessions count it
// down here, so a computer clock an hour off can't end a seat at once.
func timeLeft(d reply, expiresAt string) *time.Duration {
	issued, ok := d.integer("issued_at")
	exp, err := time.Parse(time.RFC3339Nano, expiresAt)
	if !ok || err != nil {
		return nil
	}
	left := exp.Sub(time.Unix(issued, 0))
	return &left
}

// Deactivate frees this device's place on the key ("Deactivate this computer"),
// so the customer can use the key on another computer. It returns how many
// more the key may deactivate in the seller's 30-day allowance (shared with the
// customer portal). A refusal is ErrInvalidLicense with Error.Code
// "invalid_key", "not_activated" (this computer is not on the key),
// "deactivation_off" or "deactivation_limit" (the seller's rules; the message
// says whom to contact). ErrNetwork (also a rate limit) when the server could
// not be reached: the computer may still be activated. Forget the key on this
// device after a success.
func (c *Client) Deactivate(ctx context.Context, key string) (removalsLeft int, err error) {
	body := keyBody(key, map[string]any{"hwid": c.device()})
	if c.productID != "" {
		body["product_id"] = c.productID
	}
	status, d, err := c.post(ctx, "/api/v1/deactivate", body)
	if err != nil {
		return 0, err
	}
	if status != 200 || d["deactivated"] != true {
		e := refusal(status, d, "The computer could not be deactivated")
		e.Code = d.str("code")
		return 0, e
	}
	left, _ := d.integer("removals_left")
	return int(left), nil
}

// Heartbeat renews a seat once. Unconfirmed (server unreachable) must never
// extend a seat on its own. expiresAt is the signed new expiry when Held.
func (c *Client) Heartbeat(ctx context.Context, leaseID string) (state HeartbeatState, expiresAt string) {
	state, expiresAt, _, _ = c.heartbeat(ctx, leaseID)
	return state, expiresAt
}

// heartbeat is Heartbeat with the time the seat has left by the server's clock.
func (c *Client) heartbeat(ctx context.Context, leaseID string) (state HeartbeatState, expiresAt string, left, fileLeft *time.Duration) {
	n := newNonce()
	status, d, err := c.post(ctx, "/api/v1/heartbeat", map[string]any{"lease_id": leaseID, "nonce": n})
	if err != nil {
		return Unconfirmed, "", nil, nil
	}
	if status == 429 {
		return Unconfirmed, "", nil, nil
	}
	if status != 200 {
		// Only Licers' own refusal ends the seat: JSON with an error. A firewall's or
		// proxy's 403, empty or a page, says nothing about it (the signed end decides).
		if strings.TrimSpace(d.str("error")) == "" {
			return Unconfirmed, "", nil, nil
		}
		return Lost, "", nil, nil
	}
	if c.verifySigned(d, []any{"pylicense.heartbeat.v1", leaseID, d["expires_at"], n}, n, "Heartbeat", true) != nil {
		return Lost, "", nil, nil
	}
	exp := d.str("expires_at")
	left = timeLeft(d, exp)
	// From a license server: never past the end of its signed file (a date, on this clock).
	if _, file, err := c.answerKey(d, true); err == nil && file != nil {
		if t, perr := time.Parse(time.RFC3339Nano, exp); perr != nil || t.Unix() > file.expiresAt {
			exp = isoDate(file.expiresAt)
		}
		if untilFile := time.Until(time.Unix(file.expiresAt, 0)); left == nil || untilFile < *left {
			left = &untilFile
		}
		untilEnd := time.Until(time.Unix(file.expiresAt, 0))
		fileLeft = &untilEnd
	}
	return Held, exp, left, fileLeft
}

// Release frees a seat. Idempotent; network errors are ignored.
func (c *Client) Release(ctx context.Context, leaseID string) {
	_, _, _ = c.post(ctx, "/api/v1/release", map[string]any{"lease_id": leaseID})
}

// ---- updates --------------------------------------------------------------------

// CheckUpdate asks whether a newer build is out. The answer is signed,
// including "no update", and so is the file's SHA-256; DownloadURL and Notes
// are not. channel "" = "stable". Check a download with VerifyDownload.
func (c *Client) CheckUpdate(ctx context.Context, key, currentVersion, channel string) (*UpdateInfo, error) {
	if channel == "" {
		channel = "stable"
	}
	n := newNonce()
	// The device id too: the seller's device blocklist applies to updates.
	status, d, err := c.post(ctx, "/api/v1/update", c.pin(keyBody(key, map[string]any{"current_version": currentVersion, "channel": channel, "nonce": n, "hwid": c.device(),
		// A key locked to one OS is checked against this, also on a device only ever activated offline.
		"platform": truncateRunes(platformString(), 60)})))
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
	// Version 2 of the signature also covers the file's SHA-256.
	sum := ""
	// Every Licers answer carries it: without it the file can't be checked.
	if _, ok := d["signature_v2"].(string); !ok {
		return nil, newErr(KindSignature, "The update answer has no file signature (signature_v2); it is not trusted")
	}
	{
		v2 := reply{}
		for k, v := range d {
			v2[k] = v
		}
		v2["signature"], v2["issued_at"] = d["signature_v2"], d["issued_at_v2"]
		if err := c.verifySigned(v2, []any{"pylicense.update.v2", d["product_id"], channel, d["update_available"], d["version"], d["filename"], size, d.str("sha256"), n}, n, "Update check", false); err != nil {
			return nil, err
		}
		if s := d.str("sha256"); len(s) == 64 {
			if _, err := hex.DecodeString(s); err == nil {
				sum = s
			}
		}
	}
	available, _ := d["update_available"].(bool)
	ended, _ := d["updates_ended"].(bool)
	until := ""
	if ended {
		until = d.str("updates_until")
	}
	return &UpdateInfo{
		UpdateAvailable: available, Version: d.str("version"), Channel: channel, ProductID: d.str("product_id"),
		Filename: d.str("filename"), Size: size, SHA256: sum, DownloadURL: d.str("download_url"), Notes: d.str("notes"),
		UpdatesEnded: ended, UpdatesUntil: until,
	}, nil
}

// VerifyDownload returns an error unless the file at path is exactly the release
// the seller published: its SHA-256 must match the signed one. A release without
// a SHA-256 is refused. Call it before running or installing the file.
func VerifyDownload(u *UpdateInfo, path string) error {
	if u == nil || u.SHA256 == "" {
		return newErr(KindSignature, "This release has no signed SHA-256, so the download can't be checked")
	}
	want, err := hex.DecodeString(u.SHA256)
	if err != nil {
		return newErr(KindSignature, "This release has no usable SHA-256")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
		return newErr(KindSignature, "The downloaded file is not the release the seller published")
	}
	return nil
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

// quotaRefusal is the seller's message of a 429 that says the monthly quota is
// used up, or "" for a plain "busy".
func quotaRefusal(body io.Reader) (string, error) {
	text, err := io.ReadAll(io.LimitReader(body, 64*1024))
	if err != nil {
		return "", err
	}
	var q struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if json.Unmarshal(text, &q) != nil || q.Code != "quota_exceeded" || strings.TrimSpace(q.Error) == "" {
		return "", nil
	}
	if r := []rune(q.Error); len(r) > 500 {
		return string(r[:500]), nil
	}
	return q.Error, nil
}
