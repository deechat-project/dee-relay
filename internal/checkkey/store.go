// Package checkkey holds the keys that may ask one question about one queue:
// is anything waiting there.
//
// An app with several profiles keeps one of them open, and the others receive
// nothing until they are. What the app can keep outside a locked profile must
// not be able to read, delete or send anything, which rules out the queue secret
// and the circle's code. A check key is what is left: random, registered by the
// open profile against proof of the queue secret, and worth one bit.
//
// Everything here is in memory and gone after a restart. The app registers again
// the next time the profile is opened.
package checkkey

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"deechat/chat-node/internal/model"
)

// keyDomain domain-separates the key hash. The app derives the same hash over
// the same bytes, so it is versioned rather than edited.
const keyDomain = "deechat.check-key.v1|"

const (
	// MaxKeys bounds the table. A constant and not a knob: deploy/memory-ceiling.sh
	// counts it as not configurable, so moving it here means moving it there.
	MaxKeys = 5000

	// MaxLifetime is how long a key answers after it was registered. An opened
	// profile registers again long before that; this is for the device that never
	// comes back.
	MaxLifetime = 30 * 24 * time.Hour

	// MinInterval is the shortest time between two answers to one key.
	MinInterval = 5 * time.Second

	// maxOwnerHashBytes bounds the owner hash. The key hash has one length.
	maxOwnerHashBytes = model.MaxHashBytes
)

var (
	// ErrUnknown: never registered here, replaced, revoked, expired, withdrawn, or
	// forgotten in a restart. One answer for all of them, because the app does the
	// same thing in every case: it stops asking until the profile is opened.
	ErrUnknown = errors.New("check key is not known to this relay")
	// ErrTooSoon: this key was answered less than MinInterval ago.
	ErrTooSoon = errors.New("check key was answered moments ago")
	// ErrInvalid: the registration is malformed.
	ErrInvalid = errors.New("check key registration is invalid")
	// ErrTaken: another queue already answers to this key.
	ErrTaken = errors.New("check key is already registered to another queue")
)

// Registration is one key and what it may ask about.
type Registration struct {
	KeyHash string
	// QueueTag is the queue the caller proved is its own.
	QueueTag string
	// OwnerHash is what POST /profile/purge names, so a purge takes the key too.
	OwnerHash string
	// NotAfter ends the key early. Zero for a caller that presented no code.
	NotAfter time.Time
	// Withdrawable marks a key registered with a code, and Withdrawals is the
	// relay's count of withdrawn codes at that moment. A number that every circle
	// on the box shares, and deliberately all this package is told: with anything
	// that differs from circle to circle, the table would list who is in each.
	Withdrawable bool
	Withdrawals  uint64
}

type entry struct {
	queueTag     string
	ownerHash    string
	expiresAt    time.Time
	withdrawable bool
	withdrawals  uint64
	answeredAt   time.Time
	// usedAt is registration or the last answer, whichever is later.
	usedAt time.Time
}

func (e entry) live(now time.Time, withdrawals uint64) bool {
	return e.expiresAt.After(now) && (!e.withdrawable || e.withdrawals == withdrawals)
}

type Store struct {
	mu      sync.Mutex
	maxKeys int
	now     func() time.Time
	keys    map[string]entry
	// byQueue is the one key each queue has, in step with keys through put and
	// drop alone.
	byQueue map[string]string
}

func NewStore(maxKeys int, now func() time.Time) *Store {
	if maxKeys <= 0 {
		maxKeys = MaxKeys
	}
	if now == nil {
		now = time.Now
	}
	return &Store{maxKeys: maxKeys, now: now, keys: make(map[string]entry), byQueue: make(map[string]string)}
}

// HashKey is what is registered and stored in place of the key itself.
func HashKey(key string) string {
	sum := sha256.Sum256([]byte(keyDomain + key))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Register stores a key for a queue, replacing the one that queue had, and
// returns when it ends.
//
// A full table drops the key that has gone unused for longest instead of refusing
// the new one. Refusing would let one burst of junk keep everybody out for as
// long as a key lasts, and a dropped key costs its owner a dot, not a message.
func (s *Store) Register(r Registration) (time.Time, error) {
	if !validHash(r.KeyHash) || r.QueueTag == "" || r.OwnerHash == "" || len(r.OwnerHash) > maxOwnerHashBytes {
		return time.Time{}, ErrInvalid
	}
	now := s.now().UTC()
	expiresAt := now.Add(MaxLifetime)
	if !r.NotAfter.IsZero() {
		if end := codeEnd(r.NotAfter.UTC(), now); end.Before(expiresAt) {
			expiresAt = end
		}
	}
	if !expiresAt.After(now) {
		return time.Time{}, ErrInvalid
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if held, exists := s.keys[r.KeyHash]; exists && held.queueTag != r.QueueTag {
		return time.Time{}, ErrTaken
	}
	s.drop(s.byQueue[r.QueueTag])
	if len(s.keys) >= s.maxKeys {
		s.dropLeastUsed()
	}
	s.keys[r.KeyHash] = entry{
		queueTag: r.QueueTag, ownerHash: r.OwnerHash, expiresAt: expiresAt,
		withdrawable: r.Withdrawable, withdrawals: r.Withdrawals, usedAt: now,
	}
	s.byQueue[r.QueueTag] = r.KeyHash
	return expiresAt, nil
}

// codeEnd is when a key registered with a code has to end: the start of the day
// (UTC) the code runs out on, or the exact moment on that last day.
//
// A code's end is close to unique on a box, so keeping it beside a queue would
// sort the table into circles as surely as naming them. Whole days do not.
func codeEnd(notAfter, now time.Time) time.Time {
	if day := notAfter.Truncate(24 * time.Hour); day.After(now) {
		return day
	}
	return notAfter
}

// Answer spends one check and returns the queue it may ask about. withdrawals is
// the relay's current count.
func (s *Store) Answer(key string, withdrawals uint64) (queueTag string, err error) {
	now := s.now().UTC()
	hash := HashKey(key)

	s.mu.Lock()
	defer s.mu.Unlock()
	held, exists := s.keys[hash]
	if !exists {
		return "", ErrUnknown
	}
	if !held.live(now, withdrawals) {
		s.drop(hash)
		return "", ErrUnknown
	}
	if !held.answeredAt.IsZero() && now.Sub(held.answeredAt) < MinInterval {
		return "", ErrTooSoon
	}
	held.answeredAt, held.usedAt = now, now
	s.keys[hash] = held
	return held.queueTag, nil
}

// Revoke forgets a key. Holding it is the only proof asked for: revoking is all
// anyone could do with a stolen one that its owner would not mind.
func (s *Store) Revoke(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(HashKey(key))
}

// RevokeOwner forgets every key registered under an owner hash.
func (s *Store) RevokeOwner(ownerHash string) int {
	if ownerHash == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropWhere(func(e entry) bool { return e.ownerHash == ownerHash })
}

// Prune drops every key that would no longer be answered.
func (s *Store) Prune(withdrawals uint64) int {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropWhere(func(e entry) bool { return !e.live(now, withdrawals) })
}

// Count is the table size, for tests. Nothing publishes it.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.keys)
}

func (s *Store) drop(hash string) {
	held, exists := s.keys[hash]
	if !exists {
		return
	}
	delete(s.keys, hash)
	delete(s.byQueue, held.queueTag)
}

func (s *Store) dropWhere(match func(entry) bool) int {
	dropped := 0
	for hash, held := range s.keys {
		if match(held) {
			s.drop(hash)
			dropped++
		}
	}
	return dropped
}

func (s *Store) dropLeastUsed() {
	var oldest string
	for hash, held := range s.keys {
		if oldest == "" || held.usedAt.Before(s.keys[oldest].usedAt) {
			oldest = hash
		}
	}
	s.drop(oldest)
}

// validHash looks at the length first, because base64 skips line breaks: 43
// characters and any number of those decode to the same 32 bytes.
func validHash(hash string) bool {
	if len(hash) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(hash)
	return err == nil && len(decoded) == sha256.Size
}
