package licers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"
)

// MaxLicenseFile is the largest .lic file (or text) accepted, in bytes.
const MaxLicenseFile = 64 * 1024

// OfflineLicense is the signed payload of a verified offline .lic file.
type OfflineLicense struct {
	// Key is set by format 1 files only; format 2 leaves the key out.
	Key string
	// LicenseID and KeyHint (the key's last 4 characters): format 2.
	LicenseID string
	KeyHint   string
	ProductID string
	Customer  string
	// ExpiresAt is in Unix seconds; 0 means it never expires.
	ExpiresAt int64
	// HWID is the device the file is locked to ("" = any device).
	HWID string
	// OSLock is "windows", "macos", "linux" or "" (any).
	OSLock string
	// Features are the signed entitlements. Numbers are json.Number.
	Features map[string]any
	// Raw is the whole signed payload.
	Raw map[string]any
}

// FeatureBool is true only when the entitlement is JSON true.
func (l *OfflineLicense) FeatureBool(name string) bool { return featureBool(l.Features, name) }

// FeatureInt returns an integer entitlement.
func (l *OfflineLicense) FeatureInt(name string) (int64, bool) { return featureInt(l.Features, name) }

// OfflineOptions narrows what VerifyOfflineLicense accepts.
type OfflineOptions struct {
	// HWID is this device's id; "" = HWID().
	HWID string
	// ProductID, if set, refuses files for your other products.
	ProductID string
}

// VerifyOfflineLicense checks a signed offline .lic file (a path, or the token
// itself) with no network call: signature, product, expiry, device and OS
// lock. opts may be nil. The expiry uses the local clock, which the user
// controls, so keep offline files short-lived.
func VerifyOfflineLicense(publicKey, tokenOrPath string, opts *OfflineOptions) (*OfflineLicense, error) {
	if opts == nil {
		opts = &OfflineOptions{}
	}
	token := tokenOrPath
	if !strings.Contains(token, "\n") && len(token) < 4096 {
		if st, err := os.Stat(token); err == nil && st.Mode().IsRegular() {
			// A license file is a few hundred bytes: a huge one is refused before it is read.
			if st.Size() > MaxLicenseFile {
				return nil, newErr(KindSignature, "License file is too large (64 KB at most)")
			}
			f, err := os.Open(token)
			if err != nil {
				return nil, newErr(KindSignature, "License file could not be read")
			}
			b, err := io.ReadAll(io.LimitReader(f, MaxLicenseFile+1))
			f.Close()
			if err != nil {
				return nil, newErr(KindSignature, "License file could not be read")
			}
			token = string(b)
		}
	}
	token = strings.TrimSpace(token)
	if len(token) > MaxLicenseFile {
		return nil, newErr(KindSignature, "License file is too large (64 KB at most)")
	}
	bad := func() error { return newErr(KindSignature, "Invalid or tampered license file") }

	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, bad()
	}
	pk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return nil, bad()
	}
	sig, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pk), []byte(parts[0]), sig) {
		return nil, bad()
	}
	raw, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, bad()
	}
	var v any
	if decodeJSON(raw, &v) != nil {
		return nil, bad()
	}
	data, ok := v.(map[string]any)
	if !ok {
		return nil, bad()
	}
	d := reply(data)

	if opts.ProductID != "" && d.str("product_id") != opts.ProductID {
		return nil, productMismatch(opts.ProductID, d.str("product_id"))
	}
	var expires int64
	switch e := d["expires_at"].(type) {
	case nil:
	case json.Number:
		f, err := e.Float64()
		if err != nil {
			return nil, newErr(KindInvalidLicense, "License file has an unreadable expiry")
		}
		if f != 0 && float64(time.Now().UnixNano())/1e9 > f {
			return nil, newErr(KindInvalidLicense, "License file has expired")
		}
		expires = int64(f)
	default:
		return nil, newErr(KindInvalidLicense, "License file has an unreadable expiry")
	}
	me := opts.HWID
	if me == "" {
		me = HWID()
	}
	if h := d.str("hwid"); h != "" && h != me {
		return nil, newErr(KindInvalidLicense, "License file is not valid for this machine")
	}
	if lock := d.str("os_lock"); lock != "" && lock != DetectOS() {
		return nil, newErr(KindInvalidLicense, "License file is not valid on this operating system")
	}
	features, _ := d["features"].(map[string]any)
	if features == nil {
		features = map[string]any{}
	}
	return &OfflineLicense{
		Key: d.str("key"), LicenseID: d.str("license_id"), KeyHint: d.str("key_hint"), ProductID: d.str("product_id"), Customer: d.str("customer"), ExpiresAt: expires,
		HWID: d.str("hwid"), OSLock: d.str("os_lock"), Features: features, Raw: data,
	}, nil
}
