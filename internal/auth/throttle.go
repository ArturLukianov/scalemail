package auth

import (
	"sync"
	"time"
)

// Throttle counts failed logins per key (a user name, a client address) and
// says how long a key must wait. The first FreeFailures failures cost
// nothing; each further one doubles the wait, starting at BaseDelay, up to
// MaxDelay. A key is forgotten after Forget without failures, and a
// successful login clears its user-name key.
//
// It lives in memory: a restart forgets every count.
type Throttle struct {
	FreeFailures int
	BaseDelay    time.Duration
	MaxDelay     time.Duration
	Forget       time.Duration
	MaxKeys      int

	mu   sync.Mutex
	keys map[string]*throttleEntry
	now  func() time.Time
}

type throttleEntry struct {
	failures int
	last     time.Time
	until    time.Time
}

// NewThrottle returns the login throttle: 5 free failures, then 30 s,
// 1 min, 2 min ... up to 15 min.
func NewThrottle() *Throttle {
	return &Throttle{
		FreeFailures: 5,
		BaseDelay:    30 * time.Second,
		MaxDelay:     15 * time.Minute,
		Forget:       time.Hour,
		MaxKeys:      100_000,
		keys:         map[string]*throttleEntry{},
		now:          time.Now,
	}
}

// Wait returns how long key must still wait; zero means it may try now.
func (t *Throttle) Wait(key string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.keys[key]
	if e == nil {
		return 0
	}
	now := t.now()
	if now.Sub(e.last) > t.Forget {
		delete(t.keys, key)
		return 0
	}
	if d := e.until.Sub(now); d > 0 {
		return d
	}
	return 0
}

// Fail records a failure of key.
func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	e := t.keys[key]
	if e == nil || now.Sub(e.last) > t.Forget {
		if len(t.keys) >= t.MaxKeys {
			t.prune(now)
		}
		e = &throttleEntry{}
		t.keys[key] = e
	}
	e.failures++
	e.last = now
	if over := e.failures - t.FreeFailures; over >= 0 {
		d := t.BaseDelay
		for i := 0; i < over && d < t.MaxDelay; i++ {
			d *= 2
		}
		e.until = now.Add(min(d, t.MaxDelay))
	}
}

// Clear forgets key.
func (t *Throttle) Clear(key string) {
	t.mu.Lock()
	delete(t.keys, key)
	t.mu.Unlock()
}

// prune drops forgotten keys and, if the map is still full, the keys that
// are not waiting, so that a flood of addresses cannot grow memory without
// bound. Keys that are waiting are kept: dropping them would lift a lockout.
func (t *Throttle) prune(now time.Time) {
	for k, e := range t.keys {
		if now.Sub(e.last) > t.Forget {
			delete(t.keys, k)
		}
	}
	if len(t.keys) < t.MaxKeys {
		return
	}
	for k, e := range t.keys {
		if !e.until.After(now) {
			delete(t.keys, k)
		}
	}
}
