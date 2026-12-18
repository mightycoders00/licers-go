package licers

import (
	"errors"
	"fmt"
)

// Kind says what went wrong. Compare with errors.Is against the Err* values:
//
//	if errors.Is(err, licers.ErrNetwork) { /* retry or grace period */ }
type Kind int

const (
	// KindNetwork: the license server could not be reached.
	KindNetwork Kind = iota + 1
	// KindServer: the server failed (HTTP 5xx). An outage, not a verdict on the key.
	KindServer
	// KindInvalidLicense: the server refused the request for this key.
	KindInvalidLicense
	// KindProductMismatch: correctly signed, but for a different product.
	KindProductMismatch
	// KindUsageExceeded: not enough usage credits left. Nothing was spent.
	KindUsageExceeded
	// KindSignature: signature, nonce or timestamp check failed (forged or replayed).
	KindSignature
	// KindProtocol: the reply was not a usable response (redirect, HTML...).
	KindProtocol
	// KindSeatUnavailable: no free floating seat, or a held seat was lost.
	KindSeatUnavailable
	// KindConfig: bad configuration, e.g. a malformed public key.
	KindConfig
	// KindSignedOut: the sign-in token stopped working (signed out, or the
	// license ended). Forget it and sign in again.
	KindSignedOut
	// KindSignIn: signing in could not start or go on (sign-in is off for the product...).
	KindSignIn
	// KindSignInDenied: the customer declined the sign-in.
	KindSignInDenied
	// KindSignInExpired: the sign-in code ran out before it was approved.
	KindSignInExpired
	// KindRateLimited: the server asked to slow down (HTTP 429). Not a verdict
	// on the key; errors.Is(err, ErrNetwork) is true for it, so retries and a
	// grace period cover it. Error.RetryAfter is the wait it asked for.
	KindRateLimited
)

// String gives the kind's name, like "invalid_license".
func (k Kind) String() string {
	switch k {
	case KindNetwork:
		return "network"
	case KindServer:
		return "server"
	case KindInvalidLicense:
		return "invalid_license"
	case KindProductMismatch:
		return "product_mismatch"
	case KindUsageExceeded:
		return "usage_exceeded"
	case KindSignature:
		return "signature"
	case KindProtocol:
		return "protocol"
	case KindSeatUnavailable:
		return "seat_unavailable"
	case KindConfig:
		return "config"
	case KindSignedOut:
		return "signed_out"
	case KindSignIn:
		return "signin"
	case KindSignInDenied:
		return "signin_denied"
	case KindSignInExpired:
		return "signin_expired"
	case KindRateLimited:
		return "rate_limited"
	}
	return "unknown"
}

// Error is every error this package returns.
type Error struct {
	// Kind says what went wrong; errors.Is with ErrNetwork, ErrInvalidLicense
	// and the other Err values tests it too.
	Kind Kind
	// Message is the reason, safe to show to the user.
	Message string
	// Status is the HTTP status behind the error, or 0.
	Status int
	// Expected and Actual are the product ids, for KindProductMismatch.
	Expected, Actual string
	// Reported is the balance the server sent with KindUsageExceeded. It is not
	// signed: fine for a message, never for a decision.
	Reported *Usage
	// RetryAfter is the wait in seconds a KindRateLimited answer asked for, or 0.
	RetryAfter int
	// Code is the server's reason, when it gave one (Deactivate: "invalid_key",
	// "not_activated", "deactivation_off", "deactivation_limit").
	Code string
	// Err is the underlying transport error, if any.
	Err error
}

// Error returns Message.
func (e *Error) Error() string { return e.Message }

// Unwrap returns the underlying transport error, if any.
func (e *Error) Unwrap() error { return e.Err }

// Is makes errors.Is(err, licers.ErrSignature) and friends work. ErrNetwork
// also matches a server failure (5xx) and a rate limit (429): none of them is
// a verdict on the key, and all call for a retry or the grace period.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok || t.Message != "" {
		return false
	}
	return t.Kind == e.Kind || (t.Kind == KindNetwork && (e.Kind == KindServer || e.Kind == KindRateLimited))
}

// Targets for errors.Is.
var (
	ErrNetwork         = &Error{Kind: KindNetwork}
	ErrServer          = &Error{Kind: KindServer}
	ErrInvalidLicense  = &Error{Kind: KindInvalidLicense}
	ErrProductMismatch = &Error{Kind: KindProductMismatch}
	ErrUsageExceeded   = &Error{Kind: KindUsageExceeded}
	ErrSignature       = &Error{Kind: KindSignature}
	ErrProtocol        = &Error{Kind: KindProtocol}
	ErrSeatUnavailable = &Error{Kind: KindSeatUnavailable}
	ErrConfig          = &Error{Kind: KindConfig}
	ErrSignedOut       = &Error{Kind: KindSignedOut}
	ErrSignIn          = &Error{Kind: KindSignIn}
	ErrSignInDenied    = &Error{Kind: KindSignInDenied}
	ErrSignInExpired   = &Error{Kind: KindSignInExpired}
	ErrRateLimited     = &Error{Kind: KindRateLimited}
)

// IsNetwork reports problems reaching the server (offline, 5xx): the cases
// where an app usually retries or applies a grace period.
func IsNetwork(err error) bool {
	return errors.Is(err, ErrNetwork) || errors.Is(err, ErrServer)
}

// IsRefusal reports that the server (or the product pin) says the key may not be used.
func IsRefusal(err error) bool {
	return errors.Is(err, ErrInvalidLicense) || errors.Is(err, ErrProductMismatch) || errors.Is(err, ErrUsageExceeded) || errors.Is(err, ErrSignedOut)
}

func newErr(k Kind, format string, args ...any) *Error {
	return &Error{Kind: k, Message: fmt.Sprintf(format, args...)}
}

func productMismatch(expected, actual string) *Error {
	shown := actual
	if shown == "" {
		shown = "none"
	}
	return &Error{
		Kind:     KindProductMismatch,
		Message:  fmt.Sprintf("This license is for a different product. Expected %s, got %s.", expected, shown),
		Expected: expected, Actual: actual,
	}
}
