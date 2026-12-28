package queue

import (
	"errors"
	"strings"
	"testing"
	"time"

	"deechat/chat-node/internal/model"
)

// A pool member is trusted to replicate, not to be up to date: one from before
// the limits may hold records this relay would not take from a caller.
func TestAnImportIsHeldToTheSameLimits(t *testing.T) {
	store := NewStore(StoreConfig{})
	expires := time.Now().UTC().Add(time.Hour)
	long := strings.Repeat("x", model.MaxMessageTextBytes+1)

	result := store.ImportSnapshot(model.SyncPayload{
		Messages: []model.MessageEnvelope{
			{ID: "ok", Sender: "alice", Recipient: "bob", EncryptedPayload: "opaque", ExpiresAt: expires},
			{ID: long, Sender: "alice", Recipient: "bob", EncryptedPayload: "opaque", ExpiresAt: expires},
			{ID: "padded", Sender: "alice", Recipient: "bob", EncryptedPayload: "opaque" + strings.Repeat(" ", 9000), ExpiresAt: expires},
		},
		Acks: []model.AckRecord{
			{ID: "ok-ack", MessageID: "m", Sender: "alice", Recipient: "bob", Type: model.AckRecipientRead, ExpiresAt: expires},
			{ID: long, MessageID: "m", Sender: "alice", Recipient: "bob", Type: model.AckRecipientRead, ExpiresAt: expires},
		},
		Purges: []model.PurgeRecord{{PurgeHash: "ok", ExpiresAt: expires}, {PurgeHash: long, ExpiresAt: expires}},
	})

	if result.AcceptedMessages != 1 || result.AcceptedAcks != 1 || result.Rejected != 4 {
		t.Fatalf("import took %+v, want one message, one ack and four rejections", result)
	}
	if stats := store.Stats(); stats.Purges != 1 {
		t.Fatalf("%d purge records are held, want 1", stats.Purges)
	}
}

func TestSpaceAroundAnAckReasonIsNotKept(t *testing.T) {
	if got := boundedAckReason("why" + strings.Repeat(" ", 20_000)); got != "" {
		t.Errorf("a reason of 20,003 bytes was kept as %q", got)
	}
	if got := boundedAckReason(" recipient_cannot_open "); got != "recipient_cannot_open" {
		t.Errorf("an ordinary reason became %q", got)
	}
}

func TestAPayloadOverItsCapIsStillToldApartFromAFieldOverIts(t *testing.T) {
	store := NewStore(StoreConfig{MaxPayloadBytes: 100})
	envelope := model.MessageEnvelope{ID: "m", Sender: "alice", Recipient: "bob", EncryptedPayload: strings.Repeat("x", 101)}
	if _, err := store.AddMessage(envelope, "node"); !errors.Is(err, ErrPayloadTooLarge) {
		t.Errorf("a payload over its cap was answered with %v", err)
	}
	envelope.EncryptedPayload, envelope.KeyID = "opaque", strings.Repeat("x", model.MaxMessageTextBytes)
	if _, err := store.AddMessage(envelope, "node"); !errors.Is(err, ErrFieldTooLong) {
		t.Errorf("a field over its limit was answered with %v", err)
	}
}
