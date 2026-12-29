package licers

import (
	"context"
	"sync"
	"time"
)

const (
	sessionGrace = 30 * time.Second
	minInterval  = 15 * time.Second
)

// FloatingSession is a held floating seat, heartbeated on a background
// goroutine. The seat can be lost while your code runs: check Active or call
// EnsureActive at safe points. Loss is decided from signed evidence only; an
// unreachable server keeps the seat only until its last signed expiry.
// Always call Stop when done (defer session.Stop()).
type FloatingSession struct {
	client *Client
	// SeatsUsed is how many seats of the key were in use when the seat was
	// checked out, this one included.
	SeatsUsed int64
	// SeatsMax is how many seats the key allows at once.
	SeatsMax int64

	mu       sync.Mutex
	leaseID  string
	lost     string
	deadline time.Time // signed end plus the grace; Active is false after it
	// notAfter: from a license server, when its server file ends. Nothing (not
	// even the grace for a lost connection) runs past it. Each heartbeat brings the
	// file in use now: a renewed one moves the end.
	notAfter time.Time

	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// StartSession checks out a seat and starts heartbeating it. onLost (may be
// nil) runs on the heartbeat goroutine if the seat goes away.
func (c *Client) StartSession(ctx context.Context, key string, onLost func(reason string)) (*FloatingSession, error) {
	lease, err := c.Lease(ctx, key)
	if err != nil {
		return nil, err
	}
	s := &FloatingSession{
		client: c, SeatsUsed: lease.SeatsUsed, SeatsMax: lease.SeatsMax, leaseID: lease.LeaseID,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	if t, err := time.Parse(time.RFC3339Nano, lease.NotAfter); err == nil {
		// Held as "this long from now" on the monotonic clock: setting the
		// computer's clock back while the app runs doesn't move it.
		s.notAfter = time.Now().Add(time.Until(t))
	}
	// The deadline is set before the heartbeat goroutine starts: Active() right
	// after StartSession already answers from the signed end.
	d0, _ := plan(lease.ExpiresAt, lease.left, time.Duration(lease.Interval)*time.Second, time.Time{})
	if !s.notAfter.IsZero() && d0.After(s.notAfter) {
		d0 = s.notAfter
	}
	s.deadline = d0
	go s.run(lease, onLost)
	return s, nil
}

// plan returns the deadline and next interval from a SIGNED expiry; the
// server's advisory interval is clamped. left, when known, is the time the seat
// has by the server's own clock, and wins over this computer's clock.
func plan(expiresAt string, left *time.Duration, interval time.Duration, prevDeadline time.Time) (time.Time, time.Duration) {
	now := time.Now()
	if interval < minInterval {
		interval = minInterval
	}
	exp, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		deadline := prevDeadline
		if deadline.IsZero() {
			deadline = now.Add(4 * interval)
		}
		return deadline, interval
	}
	remaining := exp.Sub(now)
	if left != nil {
		remaining = *left
	}
	if remaining <= 0 {
		// The grace runs from the signed end: a lease already past it gets what is left.
		return now.Add(remaining + sessionGrace), interval
	}
	if half := remaining / 2; half < interval {
		interval = half
		if interval < time.Second {
			interval = time.Second
		}
	}
	return now.Add(remaining + sessionGrace), interval
}

func (s *FloatingSession) run(lease *Lease, onLost func(string)) {
	defer close(s.done)
	// The server's advice stays the base: a cadence shortened once (a lease near
	// its end) is not taken as the new advice.
	advised := time.Duration(lease.Interval) * time.Second
	deadline, interval := plan(lease.ExpiresAt, lease.left, advised, time.Time{})
	capped := func() { // (only this goroutine writes notAfter, under mu)
		if s.notAfter.IsZero() {
			return
		}
		if deadline.After(s.notAfter) {
			deadline = s.notAfter
		}
		left := time.Until(s.notAfter)
		if left > 2*time.Second {
			left /= 2 // asked again halfway: a file renewed before the end is seen in time
		}
		if left < interval {
			interval = left
			if interval < 100*time.Millisecond {
				interval = 100 * time.Millisecond
			}
		}
	}
	capped()
	s.setDeadline(deadline)
	lose := func(reason string) {
		s.mu.Lock()
		s.leaseID, s.lost = "", reason
		s.mu.Unlock()
		if onLost != nil {
			onLost(reason)
		}
	}
	for {
		timer := time.NewTimer(interval)
		select {
		case <-s.stop:
			timer.Stop()
			return
		case <-timer.C:
		}
		id := s.LeaseID()
		if id == "" {
			return
		}
		if !s.notAfter.IsZero() && !time.Now().Before(s.notAfter) {
			lose("The license server's license has ended.")
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-s.stop:
				cancel()
			case <-ctx.Done():
			}
		}()
		state, exp, left, fileLeft := s.client.heartbeat(ctx, id)
		cancel()
		select {
		case <-s.stop:
			return
		default:
		}
		switch state {
		case Lost:
			lose("The license server ended this session.")
			return
		case Held:
			deadline, interval = plan(exp, left, advised, deadline)
			if fileLeft != nil {
				s.mu.Lock()
				s.notAfter = time.Now().Add(*fileLeft)
				s.mu.Unlock()
			}
			capped()
			s.setDeadline(deadline)
		case Unconfirmed:
			if time.Now().After(deadline) {
				lose("Lost contact with the license server and the seat has expired.")
				return
			}
		}
	}
}

// Active is true while the seat is held: never past its signed end plus the
// grace, even while a heartbeat is still waiting for an answer. No network call.
func (s *FloatingSession) Active() bool {
	s.mu.Lock()
	held, deadline, notAfter := s.leaseID != "", s.deadline, s.notAfter
	s.mu.Unlock()
	now := time.Now()
	return held && (deadline.IsZero() || !now.After(deadline)) && (notAfter.IsZero() || now.Before(notAfter))
}

func (s *FloatingSession) setDeadline(d time.Time) {
	s.mu.Lock()
	s.deadline = d
	s.mu.Unlock()
}

// LeaseID is the held seat's id, or "" once it is lost or stopped.
func (s *FloatingSession) LeaseID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.leaseID
}

// LostReason says why the seat was lost, or "".
func (s *FloatingSession) LostReason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lost
}

// EnsureActive returns ErrSeatUnavailable once the seat is lost. No network call.
func (s *FloatingSession) EnsureActive() error {
	if s.Active() {
		return nil
	}
	reason := s.LostReason()
	if reason == "" {
		reason = "This session no longer holds a seat."
	}
	return &Error{Kind: KindSeatUnavailable, Message: reason}
}

// Stop ends heartbeating and frees the seat. Safe to call more than once;
// onLost never runs after Stop returns.
func (s *FloatingSession) Stop() {
	s.once.Do(func() {
		close(s.stop)
		<-s.done
		s.mu.Lock()
		id := s.leaseID
		s.leaseID = ""
		s.mu.Unlock()
		if id != "" {
			ctx, cancel := context.WithTimeout(context.Background(), s.client.http.Timeout)
			defer cancel()
			s.client.Release(ctx, id)
		}
	})
}
