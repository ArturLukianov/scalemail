package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"time"

	"scalemail/internal/store"
)

// Modes of auth.mode in the configuration.
const (
	ModeNone  = "none"  // no login; everybody is an administrator
	ModeLocal = "local" // users and sessions in the database
)

// Store is the part of the database the service uses; *store.DB.
type Store interface {
	CreateUser(ctx context.Context, u *store.User) error
	GetUserByName(ctx context.Context, name string) (*store.User, error)
	ListUsers(ctx context.Context) ([]store.User, error)
	UpdateUser(ctx context.Context, name string, dropSessions bool, fn func(*store.User) error) (*store.User, error)
	DeleteUser(ctx context.Context, name string) error
	SetLastLogin(ctx context.Context, id uint, t time.Time) error
	SetPasswordHash(ctx context.Context, id uint, hash string) error

	CreateSession(ctx context.Context, s *store.Session) error
	GetSession(ctx context.Context, idHash string) (*store.Session, *store.User, error)
	TouchSession(ctx context.Context, idHash string, t time.Time) error
	DeleteSession(ctx context.Context, idHash string) error
	PurgeSessions(ctx context.Context, t, idleBefore time.Time) (int64, error)

	AddAudit(ctx context.Context, e *store.AuditEntry, keep int) error
	ListAudit(ctx context.Context, f store.AuditFilter) (store.AuditPage, error)
}

type Config struct {
	Mode        string
	IdleTimeout time.Duration // default 2 h
	MaxLifetime time.Duration // default 12 h
	AuditKeep   int           // newest audit entries kept; 0 keeps all
	Params      Argon2Params  // default DefaultParams
}

// User is a console account as the rest of the program sees it: never with
// its password hash.
type User struct {
	ID          uint
	Name        string
	Role        Role
	Disabled    bool
	CreatedAt   time.Time
	LastLoginAt *time.Time
}

func (u *User) Can(min Role) bool { return u != nil && !u.Disabled && u.Role.AtLeast(min) }

// Anonymous is who acts when auth.mode is none: an administrator.
var Anonymous = &User{Name: "anonymous", Role: RoleAdmin}

var (
	ErrBadCredentials = errors.New("wrong user name or password")
	ErrWrongPassword  = errors.New("the current password is wrong")
	ErrNoSession      = errors.New("not signed in")
	ErrLoginOff       = errors.New("login is not enabled (auth.mode is none)")
	ErrUserExists     = errors.New("a user with this name exists")
	ErrNoUser         = errors.New("no such user")
	ErrLastAdmin      = errors.New("the last enabled administrator cannot be deleted, disabled or demoted")
	ErrSelf           = errors.New("you cannot delete your own account")
	ErrBadRole        = errors.New("role must be admin, operator or observer")
)

// ThrottledError says that a login must wait.
type ThrottledError struct{ Wait time.Duration }

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("too many failed sign-ins; try again in %s", e.Wait.Round(time.Second))
}

// Service is the console's authentication. It is safe for concurrent use.
type Service struct {
	st       Store
	cfg      Config
	throttle *Throttle
	log      *slog.Logger
	now      func() time.Time
	// dummy is verified for unknown or disabled users so that the time a
	// failed login takes does not tell whether the name exists.
	dummy string
	// verifying bounds concurrent password checks: each takes 19 MiB, and
	// login is open to anyone who reaches the listener.
	verifying chan struct{}
}

func New(st Store, cfg Config, log *slog.Logger) (*Service, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeNone
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 2 * time.Hour
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = 12 * time.Hour
	}
	if cfg.Params == (Argon2Params{}) {
		cfg.Params = DefaultParams
	}
	if log == nil {
		log = slog.Default()
	}
	var b [32]byte
	_, _ = rand.Read(b[:])
	dummy, err := HashPassword(base64.RawStdEncoding.EncodeToString(b[:]), cfg.Params)
	if err != nil {
		return nil, err
	}
	return &Service{st: st, cfg: cfg, throttle: NewThrottle(), log: log, now: time.Now, dummy: dummy,
		verifying: make(chan struct{}, max(2, runtime.NumCPU()))}, nil
}

func (s *Service) Mode() string        { return s.cfg.Mode }
func (s *Service) Enabled() bool       { return s.cfg.Mode == ModeLocal }
func (s *Service) Config() Config      { return s.cfg }
func (s *Service) Throttle() *Throttle { return s.throttle }

func toUser(u *store.User) *User {
	return &User{ID: u.ID, Name: u.Name, Role: Role(u.Role), Disabled: u.Disabled, CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt}
}

// newToken returns a random 256-bit session ID and the hash that is stored.
func newToken() (token, hash string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b[:])
	return token, hashToken(token), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// validToken rejects cookie values that cannot be ours before the database
// is asked.
func validToken(token string) bool {
	if len(token) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(token)
	return err == nil
}

func (s *Service) newSession(ctx context.Context, userID uint) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	t := s.now()
	err = s.st.CreateSession(ctx, &store.Session{IDHash: hash, UserID: userID, CreatedAt: t, LastSeenAt: t, ExpiresAt: t.Add(s.cfg.MaxLifetime)})
	if err != nil {
		return "", err
	}
	return token, nil
}

func userKey(name string) string { return "u:" + name }
func addrKey(addr string) string { return "a:" + addr }

// Login checks a user name and password from client and starts a session.
// oldToken, the session cookie the browser sent if any, is ended: the
// session ID changes at every login. Errors are ErrBadCredentials for any
// wrong name, password or disabled account, or *ThrottledError.
func (s *Service) Login(ctx context.Context, name, password, client, oldToken string) (string, *User, error) {
	if !s.Enabled() {
		return "", nil, ErrLoginOff
	}
	norm, nameErr := NormalizeName(name)
	if nameErr != nil {
		norm = "" // still verified against the dummy hash below
	}
	keys := []string{addrKey(client)}
	if norm != "" {
		keys = append(keys, userKey(norm))
	}
	var wait time.Duration
	for _, k := range keys {
		wait = max(wait, s.throttle.Wait(k))
	}
	if wait > 0 {
		s.audit(ctx, auditName(norm, nil), ActionLogin, "", ResultThrottled, client, "")
		return "", nil, &ThrottledError{Wait: wait}
	}

	var su *store.User
	if norm != "" {
		u, err := s.st.GetUserByName(ctx, norm)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", nil, err
		}
		su = u
	}
	hash := s.dummy
	if su != nil {
		hash = su.PasswordHash
	}
	ok, rehash, err := s.verify(ctx, hash, password)
	if ctx.Err() != nil {
		return "", nil, ctx.Err()
	}
	if err != nil {
		s.log.Error("auth: stored password hash unreadable", "user", norm)
		ok = false
	}
	if su == nil || su.Disabled || !ok || len(password) > 4*MaxPasswordLen {
		for _, k := range keys {
			s.throttle.Fail(k)
		}
		s.audit(ctx, auditName(norm, su), ActionLogin, "", ResultFailure, client, "")
		return "", nil, ErrBadCredentials
	}
	s.throttle.Clear(userKey(norm))

	if oldToken != "" && validToken(oldToken) {
		_ = s.st.DeleteSession(ctx, hashToken(oldToken))
	}
	if rehash {
		if h, err := HashPassword(password, s.cfg.Params); err == nil {
			if err := s.st.SetPasswordHash(ctx, su.ID, h); err != nil {
				s.log.Warn("auth: rehash failed", "user", su.Name, "error", err)
			}
		}
	}
	token, err := s.newSession(ctx, su.ID)
	if err != nil {
		return "", nil, err
	}
	t := s.now()
	if err := s.st.SetLastLogin(ctx, su.ID, t); err != nil {
		s.log.Warn("auth: last login not stored", "user", su.Name, "error", err)
	}
	u := toUser(su)
	u.LastLoginAt = &t
	s.audit(ctx, su.Name, ActionLogin, "", ResultSuccess, client, "")
	return token, u, nil
}

// auditName is what the audit log records as the user of a failed login:
// the name only when such an account exists, because people sometimes type
// their password into the name field.
func auditName(norm string, su *store.User) string {
	if su != nil {
		return su.Name
	}
	if norm == "" {
		return ""
	}
	return "(unknown)"
}

// Authenticate returns the user of a session cookie value, ending the
// session when it is past its idle timeout or absolute lifetime or its user
// is disabled.
func (s *Service) Authenticate(ctx context.Context, token string) (*User, error) {
	if !s.Enabled() {
		return Anonymous, nil
	}
	if !validToken(token) {
		return nil, ErrNoSession
	}
	hash := hashToken(token)
	se, su, err := s.st.GetSession(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	t := s.now()
	if su.Disabled || !t.Before(se.ExpiresAt) || t.Sub(se.LastSeenAt) >= s.cfg.IdleTimeout {
		_ = s.st.DeleteSession(ctx, hash)
		return nil, ErrNoSession
	}
	// One write a minute is precise enough for an idle timeout of hours.
	if t.Sub(se.LastSeenAt) >= time.Minute {
		if err := s.st.TouchSession(ctx, hash, t); err != nil {
			s.log.Warn("auth: session not touched", "error", err)
		}
	}
	return toUser(su), nil
}

// Logout ends the session of token, if there is one, and returns its user.
func (s *Service) Logout(ctx context.Context, token string) (*User, error) {
	if !s.Enabled() || !validToken(token) {
		return nil, ErrNoSession
	}
	hash := hashToken(token)
	_, su, err := s.st.GetSession(ctx, hash)
	if err != nil {
		return nil, ErrNoSession
	}
	if err := s.st.DeleteSession(ctx, hash); err != nil {
		return nil, err
	}
	return toUser(su), nil
}

// ChangePassword changes u's own password after checking the current one.
// Every session of u ends; the returned token is a new session for the
// browser that asked.
func (s *Service) ChangePassword(ctx context.Context, u *User, current, next string) (string, error) {
	if !s.Enabled() {
		return "", ErrLoginOff
	}
	key := userKey(u.Name)
	if w := s.throttle.Wait(key); w > 0 {
		return "", &ThrottledError{Wait: w}
	}
	su, err := s.st.GetUserByName(ctx, u.Name)
	if err != nil {
		return "", ErrNoSession
	}
	ok, _, err := s.verify(ctx, su.PasswordHash, current)
	if err != nil || !ok {
		s.throttle.Fail(key)
		return "", ErrWrongPassword
	}
	if err := CheckPassword(su.Name, next); err != nil {
		return "", err
	}
	if err := s.setPassword(ctx, su.Name, next); err != nil {
		return "", err
	}
	return s.newSession(ctx, su.ID)
}

func (s *Service) setPassword(ctx context.Context, name, password string) error {
	h, err := HashPassword(password, s.cfg.Params)
	if err != nil {
		return err
	}
	_, err = s.st.UpdateUser(ctx, name, true, func(u *store.User) error {
		u.PasswordHash = h
		return nil
	})
	return mapStoreErr(err)
}

func mapStoreErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return ErrNoUser
	case errors.Is(err, store.ErrExists):
		return ErrUserExists
	case errors.Is(err, store.ErrLastAdmin):
		return ErrLastAdmin
	}
	return err
}

// CreateUser adds an account. name is normalised; the password must pass
// CheckPassword.
func (s *Service) CreateUser(ctx context.Context, name string, role Role, password string) (*User, error) {
	norm, err := NormalizeName(name)
	if err != nil {
		return nil, err
	}
	if !role.Valid() {
		return nil, ErrBadRole
	}
	if err := CheckPassword(norm, password); err != nil {
		return nil, err
	}
	h, err := HashPassword(password, s.cfg.Params)
	if err != nil {
		return nil, err
	}
	su := &store.User{Name: norm, Role: string(role), PasswordHash: h}
	if err := s.st.CreateUser(ctx, su); err != nil {
		return nil, mapStoreErr(err)
	}
	return toUser(su), nil
}

func (s *Service) ListUsers(ctx context.Context) ([]User, error) {
	list, err := s.st.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]User, 0, len(list))
	for i := range list {
		out = append(out, *toUser(&list[i]))
	}
	return out, nil
}

func (s *Service) GetUser(ctx context.Context, name string) (*User, error) {
	norm, err := NormalizeName(name)
	if err != nil {
		return nil, ErrNoUser
	}
	su, err := s.st.GetUserByName(ctx, norm)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toUser(su), nil
}

// SetRole changes a user's role; their sessions end.
func (s *Service) SetRole(ctx context.Context, name string, role Role) (*User, error) {
	if !role.Valid() {
		return nil, ErrBadRole
	}
	return s.update(ctx, name, func(u *store.User) { u.Role = string(role) })
}

// SetDisabled disables or enables a user; disabling ends their sessions.
func (s *Service) SetDisabled(ctx context.Context, name string, disabled bool) (*User, error) {
	return s.update(ctx, name, func(u *store.User) { u.Disabled = disabled })
}

func (s *Service) update(ctx context.Context, name string, fn func(*store.User)) (*User, error) {
	norm, err := NormalizeName(name)
	if err != nil {
		return nil, ErrNoUser
	}
	su, err := s.st.UpdateUser(ctx, norm, true, func(u *store.User) error { fn(u); return nil })
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toUser(su), nil
}

// ResetPassword sets another user's password (administrators, the CLI);
// their sessions end.
func (s *Service) ResetPassword(ctx context.Context, name, password string) error {
	norm, err := NormalizeName(name)
	if err != nil {
		return ErrNoUser
	}
	if err := CheckPassword(norm, password); err != nil {
		return err
	}
	return s.setPassword(ctx, norm, password)
}

// DeleteUser removes an account. actor may not delete themselves.
func (s *Service) DeleteUser(ctx context.Context, actor *User, name string) error {
	norm, err := NormalizeName(name)
	if err != nil {
		return ErrNoUser
	}
	if actor != nil && actor.ID != 0 && actor.Name == norm {
		return ErrSelf
	}
	return mapStoreErr(s.st.DeleteUser(ctx, norm))
}

// RunCleanup deletes ended sessions every interval until ctx ends.
func (s *Service) RunCleanup(ctx context.Context, interval time.Duration) {
	if !s.Enabled() {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		now := s.now()
		if _, err := s.st.PurgeSessions(ctx, now, now.Add(-s.cfg.IdleTimeout)); err != nil && ctx.Err() == nil {
			s.log.Warn("auth: session cleanup", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// verify checks a password against a hash, waiting for a free slot.
func (s *Service) verify(ctx context.Context, hash, password string) (bool, bool, error) {
	select {
	case s.verifying <- struct{}{}:
	case <-ctx.Done():
		return false, false, ctx.Err()
	}
	defer func() { <-s.verifying }()
	return VerifyPassword(hash, password, s.cfg.Params)
}
