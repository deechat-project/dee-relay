package queue

import (
	"errors"
	"testing"
	"time"

	"deechat/chat-node/internal/model"
)

func TestHasWaitingAnswersForMailAndNothingElse(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := capacityStore(func() time.Time { return clock })
	owner := NewAuth([]string{ownerSecret}, false)
	tag := TagForSecret(ownerSecret)

	if store.HasWaiting(tag, clock) || store.HasWaiting("", clock) {
		t.Fatal("an empty queue has something waiting")
	}
	if _, err := store.AddMessage(taggedEnvelope("msg-1", clock), "node-a"); err != nil {
		t.Fatalf("AddMessage: %v", err)
	}
	if !store.HasWaiting(tag, clock) {
		t.Fatal("a queued message was not reported")
	}
	if store.HasWaiting(TagForSecret(strangerSecret), clock) {
		t.Fatal("somebody else's queue reported it")
	}
	// Expired but not yet swept: a fetch would not return it either.
	if store.HasWaiting(tag, clock.Add(100*time.Hour)) {
		t.Fatal("an expired message was reported")
	}
	if err := store.AddAckWithGrant(readAck("ack-1", "msg-1", clock), "node-a", Grant{}, owner); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if store.HasWaiting(tag, clock) {
		t.Fatal("a receipt, or a delivered message, was reported")
	}
	// An untagged envelope belongs to no queue anybody could register for.
	if _, err := store.AddMessage(envelopeTo("untagged", "bob-route"), "node-a"); err != nil {
		t.Fatalf("AddMessage: %v", err)
	}
	if store.HasWaiting("", clock) || len(store.messagesByTag) != 0 {
		t.Fatal("untagged mail was indexed under an empty tag")
	}
}

// An app sends no receipt to somebody it has blocked, or to a stranger, so their
// messages stay queued after they were read.
func TestHasWaitingForgetsWhatItsOwnerFetched(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := capacityStore(func() time.Time { return clock })
	tag := TagForSecret(ownerSecret)
	recipient := taggedEnvelope("msg-1", clock).Recipient
	for _, id := range []string{"msg-1", "msg-2"} {
		if _, err := store.AddMessage(taggedEnvelope(id, clock), "node-a"); err != nil {
			t.Fatalf("AddMessage: %v", err)
		}
	}

	// Neither a stranger's request nor one that returned only a part is a fetch
	// of everything.
	store.MessagesForRecipient(recipient, 10, NewAuth([]string{strangerSecret}, false))
	store.MessagesForRecipient(recipient, 10, TrustedAuth())
	owner := NewAuth([]string{ownerSecret}, false)
	if got := store.MessagesForRecipient(recipient, 1, owner); len(got) != 1 {
		t.Fatalf("fetched %d messages, want 1", len(got))
	}
	if !store.HasWaiting(tag, clock) {
		t.Fatal("a message nobody has fetched was not reported")
	}
	if got := store.MessagesForRecipient(recipient, 10, owner); len(got) != 2 {
		t.Fatalf("fetched %d messages, want 2: a fetch deletes nothing", len(got))
	}
	if store.HasWaiting(tag, clock) || len(store.messagesByTag) != 0 {
		t.Fatal("a message its owner has already fetched was reported")
	}
	// A resend of one of them is no news either.
	if _, err := store.AddMessage(taggedEnvelope("msg-1", clock), "node-a"); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("AddMessage of a repeat: %v, want ErrDuplicate", err)
	}
	if store.HasWaiting(tag, clock) {
		t.Fatal("a repeated message was reported")
	}
	if _, err := store.AddMessage(taggedEnvelope("msg-3", clock), "node-a"); err != nil {
		t.Fatalf("AddMessage: %v", err)
	}
	if !store.HasWaiting(tag, clock) {
		t.Fatal("a new message was not reported")
	}
}

func TestHasWaitingSeesReplicatedMail(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := capacityStore(func() time.Time { return now })
	result := store.ImportSnapshot(model.SyncPayload{Messages: []model.MessageEnvelope{taggedEnvelope("msg-1", now)}})
	if result.AcceptedMessages != 1 || !store.HasWaiting(TagForSecret(ownerSecret), now) {
		t.Fatalf("mail that arrived from a pool member was not reported: %+v", result)
	}
}

// The purge route proves nothing beyond the hash, so a recipient shown it
// could delete everything its sender has waiting, to anybody.
func TestARecipientIsNeverShownThePurgeHash(t *testing.T) {
	store := capacityStore(time.Now)
	envelope := queueEnvelope("m-1", "owner-a")
	envelope.Metadata["type"] = "text"
	if _, err := store.AddMessage(envelope, "node-a"); err != nil {
		t.Fatalf("AddMessage: %v", err)
	}

	fetched := store.MessagesForRecipient("bob", 10, TrustedAuth())
	if len(fetched) != 1 {
		t.Fatalf("fetched %d messages, want 1", len(fetched))
	}
	if _, shown := fetched[0].Metadata["purgeHash"]; shown {
		t.Error("the recipient was handed the sender's purge hash")
	}
	if fetched[0].Metadata["type"] != "text" {
		t.Errorf("the rest of the metadata was lost: %v", fetched[0].Metadata)
	}

	// A pool member still needs it, or a purge would not reach the copy there.
	if got := store.Snapshot(10).Messages[0].Metadata["purgeHash"]; got != "owner-a" {
		t.Errorf("a mesh snapshot carries purge hash %q, want owner-a", got)
	}
	if messages, _ := store.PurgeOwner("owner-a"); messages != 1 {
		t.Errorf("the sender's own purge removed %d messages after a fetch, want 1", messages)
	}
}

// The recipient had this message by another road first, so the relay
// holds the receipt before the copy it acknowledges, and is then sent the same
// receipt again.
func TestARepeatedAckStillDeletesTheMessage(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	store := capacityStore(func() time.Time { return now })
	owner := NewAuth([]string{ownerSecret}, false)
	if err := store.AddAckWithGrant(readAck("ack-1", "msg-1", now), "node-a", Grant{}, owner); err != nil {
		t.Fatalf("first ack: %v", err)
	}
	if _, err := store.AddMessage(taggedEnvelope("msg-1", now), "node-a"); err != nil {
		t.Fatalf("AddMessage: %v", err)
	}

	stranger := NewAuth([]string{strangerSecret}, true)
	if err := store.AddAckWithGrant(readAck("ack-1", "msg-1", now), "node-a", Grant{}, stranger); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("a stranger repeating the ack = %v, want ErrNotOwned", err)
	}
	if got := store.Stats().Messages; got != 1 {
		t.Fatal("a stranger deleted the message by repeating somebody's ack id")
	}

	if err := store.AddAckWithGrant(readAck("ack-1", "msg-1", now), "node-a", Grant{}, owner); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("the repeated ack = %v, want ErrDuplicate", err)
	}
	if got := store.Stats().Messages; got != 0 {
		t.Fatal("the repeated ack left the message queued")
	}
}
