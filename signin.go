package licers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// keyBody puts a sign-in token ("lst_...") in "token" and a license key in "key".
func keyBody(key string, more map[string]any) map[string]any {
	if strings.HasPrefix(key, "lst_") {
		more["token"] = key
	} else {
		more["key"] = key
	}
	return more
}

// refusal is the error for a refused call: ErrSignedOut when a sign-in token
// stopped working, else ErrInvalidLicense.
func refusal(status int, d reply, fallback string) *Error {
	if d["signed_out"] == true {
		return &Error{Kind: KindSignedOut, Status: status, Message: errorOr(d, fallback)}
	}
	// The server's reason goes with it, when it gave one (not_in_beta, os_locked, not_activated...).
	return &Error{Kind: KindInvalidLicense, Status: status, Message: errorOr(d, fallback), Code: d.str("code")}
}

// ---- sign in instead of a key ------------------------------------------------------

// SignIn is a sign-in waiting for the customer, from Client.StartSignIn.
type SignIn struct {
	// Code is shown to the user, like "BCDF-GHJK".
	Code string
	// URL is opened in the browser.
	URL string
	// ExpiresIn is how long the code lasts.
	ExpiresIn time.Duration
	// Email is who approved, once approved.
	Email string

	c        *Client
	poll     string
	interval time.Duration
	hold     time.Duration
	deadline time.Time
}

// StartSignIn starts signing in with email instead of a key. Show s.Code, open
// s.URL in the browser, then call s.Wait for the token. The customer signs in
// to the customer portal with the email on their license and approves this
// device. Needs Options.ProductID, and the product must allow it (Products
// page, "Sign in with email").
func (c *Client) StartSignIn(ctx context.Context) (*SignIn, error) {
	if c.productID == "" {
		return nil, newErr(KindConfig, "ProductID is required to sign in: set it in Options")
	}
	name, _ := os.Hostname()
	status, d, err := c.post(ctx, "/api/v1/signin/start", map[string]any{
		"product_id": c.productID, "hwid": c.device(),
		"device_name": truncateRunes(name, 120), "platform": truncateRunes(platformString(), 60),
	})
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, &Error{Kind: KindSignIn, Status: status, Message: errorOr(d, "Could not start signing in")}
	}
	for _, f := range []string{"code", "url", "poll"} {
		if d.str(f) == "" {
			return nil, newErr(KindProtocol, "The sign-in answer is missing %s", f)
		}
	}
	expires, ok := d.integer("expires_in")
	if !ok || expires <= 0 {
		expires = 600
	}
	interval, ok := d.integer("interval")
	if !ok || interval < 1 {
		interval = 5
	}
	return &SignIn{
		Code: d.str("code"), URL: d.str("url"), ExpiresIn: time.Duration(expires) * time.Second,
		c: c, poll: d.str("poll"), interval: time.Duration(interval) * time.Second,
		deadline: time.Now().Add(time.Duration(expires+60) * time.Second),
	}, nil
}

// SignIn signs in and returns a token to use instead of a license key. It calls
// onCode so you can show the code and open the URL (nil prints them to
// stderr), then waits for the approval. Keep the token (it works only on this
// device) and pass it wherever a key goes. When it stops working, calls return
// ErrSignedOut (or Validate gives SignedOut: true).
func (c *Client) SignIn(ctx context.Context, onCode func(s *SignIn)) (string, error) {
	s, err := c.StartSignIn(ctx)
	if err != nil {
		return "", err
	}
	if onCode != nil {
		onCode(s)
	} else {
		fmt.Fprintf(os.Stderr, "To sign in, open %s and enter the code %s\n", s.URL, s.Code)
	}
	return s.Wait(ctx)
}

// SignOut ends a sign-in on the server. Forget the token yourself too.
func (c *Client) SignOut(ctx context.Context, token string) error {
	status, d, err := c.post(ctx, "/api/v1/signout", map[string]any{"token": token})
	if err != nil {
		return err
	}
	// Only a confirmed sign-out counts (a refusal is not reported as done).
	if st, _ := d["status"].(string); status != 200 || st != "signed_out" {
		return &Error{Kind: KindSignIn, Status: status, Message: errorOr(d, "The server did not confirm the sign-out")}
	}
	return nil
}

// Check asks once: the token when approved, else "". Errors are ErrSignInDenied
// or ErrSignInExpired when the sign-in is over.
func (s *SignIn) Check(ctx context.Context) (string, error) {
	status, d, err := s.c.post(ctx, "/api/v1/signin/poll", map[string]any{"poll": s.poll})
	if err != nil {
		return "", err
	}
	if status != 200 {
		return "", &Error{Kind: KindSignIn, Status: status, Message: errorOr(d, "Signing in failed")}
	}
	switch d.str("status") {
	case "approved":
		t := d.str("token")
		if !strings.HasPrefix(t, "lst_") {
			return "", newErr(KindProtocol, "The sign-in answer has no token")
		}
		s.Email = d.str("email")
		return t, nil
	case "denied":
		return "", &Error{Kind: KindSignInDenied, Message: errorOr(d, "Signing in was declined")}
	case "expired":
		return "", &Error{Kind: KindSignInExpired, Message: errorOr(d, "The sign-in code ran out")}
	case "slow_down":
		// At most a minute between asks (a huge number would also overflow).
		if iv, ok := d.integer("interval"); ok && iv > 0 && iv <= 60 && time.Duration(iv)*time.Second > s.interval {
			s.interval = time.Duration(iv) * time.Second
		} else {
			s.interval += 2 * time.Second
		}
	}
	return "", nil
}

// Wait polls until approved and returns the token. Network trouble is retried
// until the code runs out or ctx ends.
// waitFor is the pause before the next ask: never past the time the sign-in has left.
func (s *SignIn) waitFor() time.Duration {
	w := s.interval
	if w > time.Minute {
		w = time.Minute
	}
	// A busy server (429) said how long to leave it alone: for this wait only.
	if s.hold > w {
		w = s.hold
	}
	s.hold = 0
	if left := time.Until(s.deadline); left < w {
		w = left
	}
	if w < 0 {
		w = 0
	}
	return w
}

// Wait asks at the server's pace until the customer approves, and returns the
// token (keep it like a key; it works only on this device). It returns an
// *Error of KindSignInDenied or KindSignInExpired when the customer declines or
// the code runs out, and ctx's error when ctx ends first.
func (s *SignIn) Wait(ctx context.Context) (string, error) {
	for {
		select {
		case <-ctx.Done():
			return "", &Error{Kind: KindSignInExpired, Message: "Stopped waiting for the sign-in to be approved", Err: ctx.Err()}
		case <-time.After(s.waitFor()):
		}
		t, err := s.Check(ctx)
		if t != "" {
			return t, nil
		}
		if err != nil && !IsNetwork(err) {
			return "", err
		}
		var e *Error
		if errors.As(err, &e) && e.Kind == KindRateLimited {
			// (An hour is past any sign-in's life; more could overflow.)
			s.hold = time.Duration(min(e.RetryAfter, 3600)) * time.Second
		}
		if time.Now().After(s.deadline) {
			return "", newErr(KindSignInExpired, "Gave up waiting for the sign-in to be approved")
		}
	}
}
