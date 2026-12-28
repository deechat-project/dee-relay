package prekey

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"deechat/chat-node/internal/model"
)

// A claimed or expired prekey is gone from the pool, so it must be gone from
// memory too. Both used to stay behind in the array under the queue, and a pool
// of 100 could hold twice that.
func TestAPrekeyThatLeftThePoolIsReleased(t *testing.T) {
	const size = 100_000
	now := time.Date(2026, 6, 16, 10, 0, 0, 0, time.UTC)

	fill := func(store *Store, count int) {
		var entries []model.PrekeyEntry
		for i := 0; i < count; i++ {
			entries = append(entries, model.PrekeyEntry{OpkID: strconv.Itoa(i) + now.String(), PublicKey: "p", Signature: "s"})
		}
		store.Publish("bob", model.PrekeyPublish{Entries: entries})
		// Far over the limit, so put in place directly: small ones would be lost in
		// the noise of the measurement.
		for i := range store.queues[bucketKey("bob", "")] {
			store.queues[bucketKey("bob", "")][i].value.Signature = strings.Repeat("s", size)
		}
	}
	held := func(store *Store) int {
		var stats runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&stats)
		runtime.KeepAlive(store)
		return int(stats.HeapAlloc)
	}

	t.Run("claimed", func(t *testing.T) {
		store := NewStoreWithLimits(Limits{ClaimBurst: 100}, func() time.Time { return now })
		empty := held(store)
		fill(store, 40)
		for i := 0; i < 39; i++ {
			store.Claim("bob", "")
		}
		if left := held(store) - empty; left > 5*size {
			t.Errorf("one prekey is left in the pool and %d bytes in memory", left)
		}
	})
	t.Run("expired", func(t *testing.T) {
		clock := now
		store := NewStoreWithLimits(Limits{PublishedTTL: time.Hour}, func() time.Time { return clock })
		empty := held(store)
		fill(store, 40)
		clock = clock.Add(30 * time.Minute)
		store.Publish("bob", model.PrekeyPublish{Entries: []model.PrekeyEntry{{OpkID: "late", PublicKey: "p", Signature: "s"}}})
		clock = clock.Add(45 * time.Minute)
		store.Prune()
		if store.Status("bob", "") != 1 {
			t.Fatalf("the pool holds %d prekeys, want the late one", store.Status("bob", ""))
		}
		if left := held(store) - empty; left > 5*size {
			t.Errorf("one prekey is left in the pool and %d bytes in memory", left)
		}
	})
}
