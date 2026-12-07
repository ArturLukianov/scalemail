// Package auth holds the console's users, sessions, roles, login throttling
// and audit log. The database side is in package store; the HTTP side is in
// package api.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are the argon2id cost parameters. They are stored with every
// hash, so they can be raised later: old hashes keep verifying and are
// rehashed at the next successful login.
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	SaltLen uint32
	KeyLen  uint32
}

// DefaultParams follow the OWASP Password Storage Cheat Sheet's first
// argon2id option: 19 MiB of memory, 2 iterations, 1 degree of parallelism.
var DefaultParams = Argon2Params{Memory: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}

// Password length limits, in characters. No composition rules (NIST SP
// 800-63B); the upper limit bounds the hashing work per request.
const (
	MinPasswordLen = 12
	MaxPasswordLen = 256
)

var (
	ErrPasswordShort = fmt.Errorf("the password must have at least %d characters", MinPasswordLen)
	ErrPasswordLong  = fmt.Errorf("the password must have at most %d characters", MaxPasswordLen)
	ErrPasswordName  = errors.New("the password must not be the user name")
	errBadHash       = errors.New("auth: malformed password hash")
)

// CheckPassword applies the password rules for a new password of user name.
func CheckPassword(name, password string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case n < MinPasswordLen:
		return ErrPasswordShort
	case n > MaxPasswordLen:
		return ErrPasswordLong
	case strings.EqualFold(strings.TrimSpace(password), name):
		return ErrPasswordName
	}
	return nil
}

// HashPassword returns the PHC-style encoding
// $argon2id$v=19$m=...,t=...,p=...$salt$key with a fresh random salt.
func HashPassword(password string, p Argon2Params) (string, error) {
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword reports whether password matches encoded, in constant time
// with respect to the key, and whether the hash uses weaker parameters than
// want and should be replaced.
func VerifyPassword(encoded, password string, want Argon2Params) (ok, rehash bool, err error) {
	p, salt, key, err := decodeHash(encoded)
	if err != nil {
		return false, false, err
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(key)))
	ok = subtle.ConstantTimeCompare(got, key) == 1
	rehash = p.Memory < want.Memory || p.Time < want.Time || uint32(len(key)) < want.KeyLen || uint32(len(salt)) < want.SaltLen
	return ok, rehash, nil
}

// Bounds on parameters read from the database, so that a corrupted or
// planted hash cannot make one login allocate gigabytes.
const (
	maxMemory = 1 << 20 // 1 GiB in KiB
	maxTime   = 20
)

func decodeHash(encoded string) (Argon2Params, []byte, []byte, error) {
	var p Argon2Params
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, nil, nil, errBadHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return p, nil, nil, errBadHash
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return p, nil, nil, errBadHash
	}
	if p.Memory < 8 || p.Memory > maxMemory || p.Time < 1 || p.Time > maxTime || p.Threads < 1 {
		return p, nil, nil, errBadHash
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return p, nil, nil, errBadHash
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return p, nil, nil, errBadHash
	}
	p.SaltLen, p.KeyLen = uint32(len(salt)), uint32(len(key))
	return p, salt, key, nil
}
