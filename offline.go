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
	// LicenseID is the key's id (format 2).
	LicenseID string
	// KeyHint is the key's last 4 characters (format 2; "" for a short key).
	KeyHint string
	// ProductID is the product the file is for.
	ProductID string
	// Customer is the customer's name on the key, or "".
	Customer string
	// ExpiresAt is in Unix seconds; 0 means it never expires.
	ExpiresAt int64
	// HWID is the device the file is locked to ("" = any device).
	HWID string
	// OSLock is "windows", "macos", "linux" or "" (any).
	OSLock string
	// Features are the signed entitlements. Numbers are json.Number.
	Features map[string]any
	// IssuedAt is when the file was made (Unix seconds), 0 if not given.
	IssuedAt int64
	// GrantID is the file's own id: a return code names it ("" in older files).
	GrantID string
	// Nonce is set in a file that answers a request code: that request's
	// one-time number.
	Nonce string
	// ActivateBy is by when (Unix seconds) a file that answers a request code
	// must be taken.
	ActivateBy int64
	// Renewable is true when the seller wants the file renewed before it ends
	// (check-in): make a renewal code with CreateOfflineRenewal.
	Renewable bool
	// KeyExpiresAt is when the key itself ends (Unix seconds, 0 = never) in a
	// renewable file.
	KeyExpiresAt int64
	// Credits is how many of the key's usage credits the app may spend with this
	// file (UseOfflineCredits); nil when the file carries none.
	Credits *int64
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
	// ProductID is your product's id. Required since 2.0.0: one account key
	// signs the files of all your products, so "" is an error before the file
	// is read. The Client's methods fill it from ClientOptions.ProductID.
	ProductID string
	// NoClockGuard turns off the clock check: by default a file is refused when
	// the clock was set back more than a day from the latest time this machine
	// has seen, or is behind the time the file was made.
	NoClockGuard bool
	// StateDir is where the SDK keeps what it remembers (the latest time seen,
	// open requests, returned files). "" = the device id's folder (LICERS_HWID_DIR).
	StateDir string
}

// VerifyOfflineLicense checks a signed offline .lic file (a path, or the token
// itself) with no network call: signature, product, expiry, device and OS
// lock. opts.ProductID is required (a nil opts is an error). The expiry uses
// the local clock, which the user controls, so keep offline files short-lived.
func VerifyOfflineLicense(publicKey, tokenOrPath string, opts *OfflineOptions) (*OfflineLicense, error) {
	if err := requireProduct(opts); err != nil {
		return nil, err
	}
	token, err := readLicenseToken(tokenOrPath)
	if err != nil {
		return nil, err
	}
	data, err := signedOffline(publicKey, token)
	if err != nil {
		return nil, err
	}
	return checkOffline(data, opts)
}

// requireProduct refuses a check without the product id (2.0.0).
func requireProduct(opts *OfflineOptions) error {
	if opts == nil || opts.ProductID == "" {
		return newErr(KindConfig, "OfflineOptions.ProductID is required: pass your product id (or ProductID in ClientOptions). One account key signs the offline files of all your products, so without it a file for another of your products would pass.")
	}
	return nil
}

// readLicenseToken reads a .lic file (or takes the text itself), at most MaxLicenseFile bytes.
func readLicenseToken(tokenOrPath string) (string, error) {
	token := tokenOrPath
	if !strings.Contains(token, "\n") && len(token) < 4096 {
		if st, err := os.Stat(token); err == nil && st.Mode().IsRegular() {
			// A license file is a few hundred bytes: a huge one is refused before it is read.
			if st.Size() > MaxLicenseFile {
				return "", newErr(KindSignature, "License file is too large (64 KB at most)")
			}
			f, err := os.Open(token)
			if err != nil {
				return "", newErr(KindSignature, "License file could not be read")
			}
			b, err := io.ReadAll(io.LimitReader(f, MaxLicenseFile+1))
			f.Close()
			if err != nil {
				return "", newErr(KindSignature, "License file could not be read")
			}
			token = string(b)
		}
	}
	token = strings.TrimSpace(token)
	if len(token) > MaxLicenseFile {
		return "", newErr(KindSignature, "License file is too large (64 KB at most)")
	}
	return token, nil
}

// signedOffline checks the signature and returns the signed payload.
func signedOffline(publicKey, token string) (map[string]any, error) {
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
	return data, nil
}

// checkOffline applies every check of an offline file to its verified payload.
func checkOffline(data map[string]any, opts *OfflineOptions) (*OfflineLicense, error) {
	d := reply(data)

	if d.str("product_id") != opts.ProductID {
		return nil, productMismatch(opts.ProductID, d.str("product_id"))
	}
	state := readOfflineState(opts.StateDir)
	grant := d.str("grant_id")
	if grant != "" {
		for _, g := range state.Returned {
			if g == grant {
				return nil, codedErr(KindInvalidLicense, "returned", "This license file was returned on this computer")
			}
		}
	}
	now := time.Now().Unix()
	issued := numInt(d["issued_at"])
	if !opts.NoClockGuard {
		if issued != 0 && now < issued-issueSkew {
			return nil, codedErr(KindInvalidLicense, "clock_behind", "This computer's clock is behind the license file's issue time. Set the correct date and time.")
		}
		if state.Seen != 0 && now < state.Seen-ClockAllowance {
			return nil, codedErr(KindInvalidLicense, "clock_set_back", "This computer's clock was set back. Set the correct date and time.")
		}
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
			if renewalDue(d) {
				return nil, codedErr(KindInvalidLicense, "renewal_due", "This license file needs renewing. Make a renewal code in the app and enter it at the activate page.")
			}
			return nil, newErr(KindInvalidLicense, "License file has expired")
		}
		expires = int64(f)
	default:
		return nil, newErr(KindInvalidLicense, "License file has an unreadable expiry")
	}
	// This device's id is read only for a file locked to one device.
	if h := d.str("hwid"); h != "" {
		me := opts.HWID
		if me == "" {
			me = HWID()
		}
		if h != me {
			return nil, newErr(KindInvalidLicense, "License file is not valid for this machine")
		}
	}
	if lock := d.str("os_lock"); lock != "" && lock != DetectOS() {
		return nil, newErr(KindInvalidLicense, "License file is not valid on this operating system")
	}
	features, _ := d["features"].(map[string]any)
	if features == nil {
		features = map[string]any{}
	}
	// Remember the latest time seen (at most once an hour, to spare the disk).
	if !opts.NoClockGuard && (state.Seen == 0 || now > state.Seen+3600) {
		_ = updateOfflineState(opts.StateDir, func(s *offlineState) {
			if now > s.Seen {
				s.Seen = now
			}
		})
	}
	return &OfflineLicense{
		Key: d.str("key"), LicenseID: d.str("license_id"), KeyHint: d.str("key_hint"), ProductID: d.str("product_id"), Customer: d.str("customer"), ExpiresAt: expires,
		HWID: d.str("hwid"), OSLock: d.str("os_lock"), Features: features, IssuedAt: issued, GrantID: grant, Nonce: d.str("nonce"), ActivateBy: numInt(d["activate_by"]),
		Renewable: d["renewable"] == true, KeyExpiresAt: numInt(d["key_expires_at"]), Credits: fileCredits(d), Raw: data,
	}, nil
}
