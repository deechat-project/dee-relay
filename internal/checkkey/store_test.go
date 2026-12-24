package checkkey

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

type clock struct{ at time.Time }

func (c *clock) now() time.Time          { return c.at }
func (c *clock) advance(d time.Duration) { c.at = c.at.Add(d) }

func newStore(capacity int) (*Store, *clock) {
	c := &clock{at: time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)}
	return NewStore(capacity, c.now), c
}

func registration(key, queue string) Registration {
	return Registration{KeyHash: HashKey(key), QueueTag: queue, OwnerHash: "owner-of-" + queue}
}

func mustRegister(t *testing.T, store *Store, r Registration) time.Time {
	t.Helper()
	expiresAt, err := store.Register(r)
	if err != nil {
		t.Fatalf("Register(%s): %v", r.QueueTag, err)
	}
	return expiresAt
}

// The app derives the same hash. Pinned, because a change here silently turns
// every registered key into an unknown one.
func TestTheKeyHashIsPinned(t *testing.T) {
	if got, want := HashKey("check-key"), "HN2Lxvlkxkz6JjJhDiZP2A5S2eb1zyR5-g8B_LNu1XY"; got != want {
		t.Fatalf("HashKey = %s, want %s", got, want)
	}
}

func TestAKeyAnswersForItsOwnQueueUntilItsLifetimeEnds(t *testing.T) {
	store, c := newStore(10)
	expiresAt := mustRegister(t, store, registration("k", "queue-a"))
	if want := c.at.Add(MaxLifetime); !expiresAt.Equal(want) {
		t.Fatalf("expires %v, want %v", expiresAt, want)
	}
	if queue, err := store.Answer("k", 0); err != nil || queue != "queue-a" {
		t.Fatalf("Answer = %q, %v", queue, err)
	}
	if _, err := store.Answer("another", 0); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an unregistered key = %v, want ErrUnknown", err)
	}
	// The hash is what a copy of this table would hold, and it answers nothing.
	if _, err := store.Answer(HashKey("k"), 0); !errors.Is(err, ErrUnknown) {
		t.Fatalf("the hash worked as the key: %v", err)
	}
	c.advance(MaxLifetime)
	if _, err := store.Answer("k", 0); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an expired key = %v, want ErrUnknown", err)
	}
	if store.Count() != 0 {
		t.Fatal("an expired key was refused and kept")
	}
}

func TestAKeyIsAnsweredOnceEveryFiveSeconds(t *testing.T) {
	store, c := newStore(10)
	mustRegister(t, store, registration("k", "queue-a"))
	mustRegister(t, store, registration("other", "queue-b"))
	if _, err := store.Answer("k", 0); err != nil {
		t.Fatal(err)
	}
	c.advance(MinInterval - time.Millisecond)
	if _, err := store.Answer("k", 0); !errors.Is(err, ErrTooSoon) {
		t.Fatalf("second answer = %v, want ErrTooSoon", err)
	}
	if _, err := store.Answer("other", 0); err != nil {
		t.Fatalf("one key's interval held another's: %v", err)
	}
	// Measured from the last answer, so a refusal does not push the next one out.
	c.advance(time.Millisecond)
	if _, err := store.Answer("k", 0); err != nil {
		t.Fatalf("after the interval: %v", err)
	}
}

func TestANewKeyReplacesTheQueuesOldOne(t *testing.T) {
	store, _ := newStore(10)
	mustRegister(t, store, registration("old", "queue-a"))
	mustRegister(t, store, registration("new", "queue-a"))
	if _, err := store.Answer("old", 0); !errors.Is(err, ErrUnknown) {
		t.Fatalf("the replaced key = %v, want ErrUnknown", err)
	}
	if _, err := store.Answer("new", 0); err != nil {
		t.Fatal(err)
	}
	if store.Count() != 1 || len(store.byQueue) != 1 {
		t.Fatalf("one queue holds %d keys and %d index entries", store.Count(), len(store.byQueue))
	}
}

func TestAKeyCannotBeTakenOverByAnotherQueue(t *testing.T) {
	store, _ := newStore(10)
	mustRegister(t, store, registration("k", "queue-a"))
	mustRegister(t, store, registration("mine", "queue-b"))
	if _, err := store.Register(registration("k", "queue-b")); !errors.Is(err, ErrTaken) {
		t.Fatalf("Register = %v, want ErrTaken", err)
	}
	if queue, _ := store.Answer("k", 0); queue != "queue-a" {
		t.Fatalf("the key now answers for %q", queue)
	}
	if _, err := store.Answer("mine", 0); err != nil {
		t.Fatalf("a refused registration cost the caller the key it had: %v", err)
	}
}

func TestMalformedRegistrationsAreRefused(t *testing.T) {
	store, c := newStore(10)
	long := make([]byte, maxOwnerHashBytes+1)
	for i := range long {
		long[i] = 'x'
	}
	for name, change := range map[string]func(*Registration){
		"no key hash":        func(r *Registration) { r.KeyHash = "" },
		"not a hash":         func(r *Registration) { r.KeyHash = "k" },
		"no queue":           func(r *Registration) { r.QueueTag = "" },
		"no owner":           func(r *Registration) { r.OwnerHash = "" },
		"an oversized owner": func(r *Registration) { r.OwnerHash = string(long) },
		"a code that ended":  func(r *Registration) { r.NotAfter = c.at },
	} {
		r := registration("k", "queue-a")
		change(&r)
		if _, err := store.Register(r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if store.Count() != 0 {
		t.Fatal("a refused registration was stored")
	}
}

// A code's end is nearly unique on a box. Stored exactly beside a queue it would
// sort this table into circles.
func TestTheCodesExactEndIsNotKept(t *testing.T) {
	store, c := newStore(10)
	r := registration("k", "queue-a")
	r.NotAfter = time.Date(2026, 12, 30, 17, 42, 13, 0, time.UTC)
	if got, want := mustRegister(t, store, r), time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("expires %v, want the start of the day, %v", got, want)
	}
	// On the last day there is no whole day left, and the key ends with the code.
	c.at = time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	if got := mustRegister(t, store, r); !got.Equal(r.NotAfter) {
		t.Fatalf("on the last day it expires %v, want %v", got, r.NotAfter)
	}
	// A code that outlives the key does not lengthen it.
	r.NotAfter = c.at.Add(365 * 24 * time.Hour)
	if got, want := mustRegister(t, store, r), c.at.Add(MaxLifetime); !got.Equal(want) {
		t.Fatalf("expires %v, want %v", got, want)
	}
}

func TestAWithdrawalEndsOnlyKeysRegisteredWithACode(t *testing.T) {
	store, _ := newStore(10)
	mustRegister(t, store, registration("open", "queue-a"))
	coded := registration("coded", "queue-b")
	coded.Withdrawable, coded.Withdrawals = true, 3
	mustRegister(t, store, coded)

	if store.Prune(3) != 0 {
		t.Fatal("a key was pruned with nothing withdrawn")
	}
	if _, err := store.Answer("coded", 4); !errors.Is(err, ErrUnknown) {
		t.Fatalf("after a withdrawal = %v, want ErrUnknown", err)
	}
	mustRegister(t, store, coded)
	if got := store.Prune(4); got != 1 {
		t.Fatalf("Prune dropped %d, want the one key registered with a code", got)
	}
	if _, err := store.Answer("open", 4); err != nil {
		t.Fatalf("a key registered without a code ended with somebody else's: %v", err)
	}
}

func TestAFullTableDropsTheKeyUnusedForLongest(t *testing.T) {
	store, c := newStore(3)
	for i := 0; i < 3; i++ {
		mustRegister(t, store, registration(fmt.Sprintf("k-%d", i), fmt.Sprintf("queue-%d", i)))
		c.advance(time.Minute)
	}
	// The oldest registration is in use, so it is not the one to go.
	if _, err := store.Answer("k-0", 0); err != nil {
		t.Fatal(err)
	}
	c.advance(time.Minute)
	mustRegister(t, store, registration("k-3", "queue-3"))
	if store.Count() != 3 || len(store.byQueue) != 3 {
		t.Fatalf("the table holds %d keys, %d index entries, want 3", store.Count(), len(store.byQueue))
	}
	if _, err := store.Answer("k-1", 0); !errors.Is(err, ErrUnknown) {
		t.Fatalf("the unused key = %v, want ErrUnknown", err)
	}
	for _, key := range []string{"k-0", "k-2", "k-3"} {
		if _, err := store.Answer(key, 0); err != nil {
			t.Errorf("%s was dropped: %v", key, err)
		}
	}
	// Replacing a queue's own key takes no other queue's slot.
	mustRegister(t, store, registration("k-3b", "queue-3"))
	if store.Count() != 3 {
		t.Fatalf("a replacement cost another queue its key; %d left", store.Count())
	}
}

func TestRevokingByKeyAndByOwner(t *testing.T) {
	store, c := newStore(10)
	mustRegister(t, store, registration("a", "queue-a"))
	mustRegister(t, store, registration("b", "queue-b"))
	store.Revoke("not registered")
	store.Revoke("a")
	if _, err := store.Answer("a", 0); !errors.Is(err, ErrUnknown) {
		t.Fatalf("a revoked key = %v", err)
	}
	if store.RevokeOwner("") != 0 || store.RevokeOwner("owner-of-queue-b") != 1 {
		t.Fatal("RevokeOwner did not drop exactly its own")
	}
	mustRegister(t, store, registration("c", "queue-c"))
	c.advance(MaxLifetime)
	store.Prune(0)
	if store.Count() != 0 || len(store.byQueue) != 0 {
		t.Fatalf("%d keys and %d index entries left", store.Count(), len(store.byQueue))
	}
}
