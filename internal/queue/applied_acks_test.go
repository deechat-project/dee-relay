package queue

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"deechat/chat-node/internal/model"
)

const senderSecret = "alice-queue-secret-32-bytes-of-random"

func taggedAck(id, messageID string, now time.Time) model.AckRecord {
	ack := readAck(id, messageID, now)
	ack.SenderTag = TagForSecret(senderSecret)
	return ack
}

func servedAckIDs(store *Store, limit int) []string {
	var ids []string
	for _, ack := range store.AcksForSender("alice", limit, NewAuth([]string{senderSecret}, true)) {
		ids = append(ids, ack.ID)
	}
	return ids
}

// TestAnAckPastTheLimitIsServedOnceTheOlderOnesAreApplied is what the mark is
// for: the oldest hundred used to fill every answer until they expired.
func TestAnAckPastTheLimitIsServedOnceTheOlderOnesAreApplied(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	store := NewStore(StoreConfig{MaxMessages: 10, MaxAcks: 500, DefaultTTL: time.Hour, Now: func() time.Time { return now }})
	for i := 0; i <= 100; i++ {
		ack := taggedAck(fmt.Sprintf("ack-%03d", i), fmt.Sprintf("msg-%03d", i), now.Add(time.Duration(i)*time.Second))
		if err := store.AddAck(ack, "node-a"); err != nil {
			t.Fatalf("AddAck(%d) = %v", i, err)
		}
	}

	first := servedAckIDs(store, 100)
	if len(first) != 100 || first[99] != "ack-099" {
		t.Fatalf("first answer = %d acks ending %q, want the 100 oldest", len(first), first[len(first)-1])
	}
	store.MarkAcksApplied(first, NewAuth([]string{senderSecret}, false))
	if got := servedAckIDs(store, 100); len(got) != 1 || got[0] != "ack-100" {
		t.Fatalf("after the report = %v, want only ack-100", got)
	}
	if got := store.Stats().Acks; got != 101 {
		t.Fatalf("records held = %d, want all 101: an applied ack is hidden, not deleted", got)
	}
}

func TestOnlyTheProvenSenderMarksAnAck(t *testing.T) {
	store, now := ownedMessageStore(t)
	untagged := readAck("ack-untagged", "msg-elsewhere", now)
	for _, ack := range []model.AckRecord{taggedAck("ack-tagged", "msg-1", now), untagged} {
		if err := store.AddAck(ack, "node-a"); err != nil {
			t.Fatalf("AddAck(%s) = %v", ack.ID, err)
		}
	}
	before := len(servedAckIDs(store, 100))

	ids := []string{"ack-tagged", "ack-untagged", "ack-nobody-has"}
	store.MarkAcksApplied(ids, NewAuth(nil, true))
	store.MarkAcksApplied(ids, NewAuth([]string{strangerSecret}, true))
	if got := len(servedAckIDs(store, 100)); got != before {
		t.Fatalf("acks served after two unproved reports = %d, want %d", got, before)
	}

	store.MarkAcksApplied(ids, NewAuth([]string{senderSecret}, true))
	served := strings.Join(servedAckIDs(store, 100), " ")
	if strings.Contains(served, "ack-tagged") {
		t.Fatalf("still served after its sender's report: %s", served)
	}
	if !strings.Contains(served, "ack-untagged") {
		t.Fatal("an untagged ack was hidden: anyone could do that to its sender")
	}
}

// TestAnAppliedAckStillKeepsTheMessageAway: a pool member that has not seen the
// ack goes on offering the message, and only the record refuses it.
func TestAnAppliedAckStillKeepsTheMessageAway(t *testing.T) {
	store, now := ownedMessageStore(t)
	if err := store.AddAck(taggedAck("ack-1", "msg-1", now), "node-a"); err != nil {
		t.Fatalf("AddAck = %v", err)
	}
	store.MarkAcksApplied([]string{"ack-1"}, NewAuth([]string{senderSecret}, false))

	result := store.ImportSnapshot(model.SyncPayload{
		Messages: []model.MessageEnvelope{taggedEnvelope("msg-1", now)},
		Acks:     []model.AckRecord{taggedAck("ack-1", "msg-1", now)},
	})
	if result.AcceptedMessages != 0 || result.AcceptedAcks != 0 || store.Stats().Messages != 0 {
		t.Fatalf("import = %+v with %d messages, want nothing accepted", result, store.Stats().Messages)
	}
	if served := servedAckIDs(store, 100); strings.Contains(strings.Join(served, " "), "ack-1") {
		t.Fatalf("the pool's copy brought the ack back: %v", served)
	}
}

// TestAReadAckIsStillTakenAfterTheDeliveredOneIsApplied, and is still held to
// the tag the message was addressed to.
func TestAReadAckIsStillTakenAfterTheDeliveredOneIsApplied(t *testing.T) {
	store, now := ownedMessageStore(t)
	delivered := taggedAck("ack-delivered", "msg-1", now)
	delivered.Type = model.AckRecipientDeviceReceived
	owner := NewAuth([]string{ownerSecret}, false)
	if err := store.AddAckWithGrant(delivered, "node-a", Grant{}, owner); err != nil {
		t.Fatalf("delivered ack = %v", err)
	}
	store.MarkAcksApplied([]string{"ack-delivered"}, NewAuth([]string{senderSecret}, false))

	read := taggedAck("ack-read", "msg-1", now)
	if err := store.AddAckWithGrant(read, "node-a", Grant{}, NewAuth([]string{strangerSecret}, false)); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("read ack from a stranger = %v, want ErrNotOwned", err)
	}
	if err := store.AddAckWithGrant(read, "node-a", Grant{}, owner); err != nil {
		t.Fatalf("read ack = %v", err)
	}
	served := strings.Join(servedAckIDs(store, 100), " ")
	if !strings.Contains(served, "ack-read") || strings.Contains(served, "ack-delivered") {
		t.Fatalf("served = %q, want the read ack without the applied one", served)
	}
}

// TestTheMarkStaysOnThisRelay: a pool member is sent the ack and not the mark.
func TestTheMarkStaysOnThisRelay(t *testing.T) {
	store, now := ownedMessageStore(t)
	if err := store.AddAck(taggedAck("ack-1", "msg-1", now), "node-a"); err != nil {
		t.Fatalf("AddAck = %v", err)
	}
	store.MarkAcksApplied([]string{"ack-1"}, NewAuth([]string{senderSecret}, false))

	wire, err := json.Marshal(store.Snapshot(100))
	if err != nil {
		t.Fatalf("Marshal = %v", err)
	}
	if !strings.Contains(string(wire), `"ack-1"`) {
		t.Fatalf("the ack left the snapshot: %s", wire)
	}
	if strings.Contains(strings.ToLower(string(wire)), "applied") {
		t.Fatalf("the snapshot carries the mark: %s", wire)
	}
	var page model.SyncPayload
	if err := json.Unmarshal(wire, &page); err != nil {
		t.Fatalf("Unmarshal = %v", err)
	}
	peer := NewStore(StoreConfig{MaxMessages: 10, MaxAcks: 30, DefaultTTL: time.Hour, Now: func() time.Time { return now }})
	peer.ImportSnapshot(page)
	if served := servedAckIDs(peer, 100); !strings.Contains(strings.Join(served, " "), "ack-1") {
		t.Fatalf("the peer serves %v, want ack-1 until it is told too", served)
	}
}
