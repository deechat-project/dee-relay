package httpapi

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"deechat/chat-node/internal/model"
)

// Every field a caller may size has a limit, and a request with one field over it
// is refused whole. See internal/model/limits.go for why a missing limit is a way
// to empty the relay, and internal/audit/counted_memory_test.go for what the
// limits add up to.

const ownerSecret = "bob-queue-secret"

func filler(n int) string { return strings.Repeat("k", n) }

func postAs(t *testing.T, server *Server, target string, body any) int {
	t.Helper()
	return post(t, server, target, body, map[string]string{queueCapabilityHeader: ownerSecret}).Code
}

func oneTimeKey(id string, size int) map[string]any {
	return map[string]any{"opkId": id, "publicKey": "pub", "signature": filler(size - len(id) - len("pub"))}
}

func limitEnvelope(id string) map[string]any {
	return map[string]any{
		"id": id, "sender": "alice", "recipient": "bob", "encryptedPayload": "opaque",
		"recipientTag": poolTag(ownerSecret), "senderTag": "st",
	}
}

func limitAck(id string) map[string]any {
	return map[string]any{"id": id, "messageId": "m-" + id, "sender": "alice", "recipient": "bob", "type": model.AckRecipientRead}
}

// textOf is how much text the string fields of a request hold.
func textOf(value map[string]any, without ...string) int {
	total := 0
	for name, field := range value {
		if s, ok := field.(string); ok && !strings.Contains(strings.Join(without, " "), name) {
			total += len(s)
		}
	}
	return total
}

func TestAFieldAtItsLimitIsTakenAndOneByteMoreIsRefused(t *testing.T) {
	soon := time.Now().UTC().Add(4 * time.Minute)
	keyHash := base64.RawURLEncoding.EncodeToString(make([]byte, 32))

	for _, field := range []struct {
		name, target string
		limit        int
		body         func(size int) any
	}{
		{"one-time prekey", "/prekeys", model.MaxPrekeyBytes, func(size int) any {
			return map[string]any{"entries": []any{oneTimeKey("opk", size)}}
		}},
		{"last-resort prekey", "/prekeys", model.MaxLastResortPrekeyBytes, func(size int) any {
			return map[string]any{"entries": []any{}, "lastResort": oneTimeKey("last", size)}
		}},
		{"device key", "/prekeys", model.MaxDeviceKeyBytes, func(size int) any {
			return map[string]any{"deviceKey": filler(size), "entries": []any{oneTimeKey("opk", 160)}}
		}},
		{"presence owner", "/presence/heartbeat", model.MaxHashBytes, func(size int) any {
			return map[string]any{"ownerHash": filler(size), "grantHash": "g", "expiresAt": soon}
		}},
		{"presence grant", "/presence/heartbeat", model.MaxHashBytes, func(size int) any {
			return map[string]any{"ownerHash": "o", "grantHash": filler(size), "expiresAt": soon}
		}},
		{"presence revoke", "/presence/revoke", model.MaxHashBytes, func(size int) any {
			return map[string]any{"ownerHash": filler(size)}
		}},
		{"profile purge", "/profile/purge", model.MaxHashBytes, func(size int) any {
			return map[string]any{"purgeHash": filler(size)}
		}},
		{"message sender", "/messages", model.MaxRoutingIDBytes, func(size int) any {
			value := limitEnvelope("m-sender")
			value["sender"] = filler(size)
			return value
		}},
		{"message recipient", "/messages", model.MaxRoutingIDBytes, func(size int) any {
			value := limitEnvelope("m-recipient")
			value["recipient"] = filler(size)
			return value
		}},
		{"message signature", "/messages", model.MaxMessageTextBytes, func(size int) any {
			value := limitEnvelope("m-signature")
			value["signature"] = filler(size - textOf(value, "encryptedPayload"))
			return value
		}},
		{"message metadata value", "/messages", model.MaxMessageTextBytes, func(size int) any {
			value := limitEnvelope("m-value")
			value["metadata"] = map[string]string{"k": filler(size - textOf(value, "encryptedPayload") - 1)}
			return value
		}},
		{"message metadata name", "/messages", model.MaxMessageTextBytes, func(size int) any {
			value := limitEnvelope("m-name")
			value["metadata"] = map[string]string{filler(size - textOf(value, "encryptedPayload") - 1): "v"}
			return value
		}},
		{"message metadata entries", "/messages", model.MaxMessageMetadata, func(size int) any {
			value, metadata := limitEnvelope("m-entries"), map[string]string{}
			for i := 0; i < size; i++ {
				metadata[fmt.Sprint(i)] = "v"
			}
			value["metadata"] = metadata
			return value
		}},
		{"ack node id", "/acks", model.MaxAckTextBytes, func(size int) any {
			value := limitAck("a-node")
			value["nodeId"] = filler(size - textOf(value))
			return value
		}},
		{"ack signature", "/acks", model.MaxAckTextBytes, func(size int) any {
			value := limitAck("a-signature")
			value["nodeId"] = "n"
			value["signature"] = filler(size - textOf(value))
			return value
		}},
		{"chunk ids", "/attachments/chunks", model.MaxChunkTextBytes, func(size int) any {
			value := attachmentChunk("c", 0)
			value["transferId"] = filler(size - textOf(value, "encryptedPayload transferId createdAt expiresAt"))
			return value
		}},
		{"check key hash", "/queue/waiting/register", len(keyHash), func(size int) any {
			// Base64 skips line breaks, so these all decode to the same 32 bytes.
			return map[string]any{"keyHash": keyHash + strings.Repeat("\n", size-len(keyHash)), "ownerHash": "o"}
		}},
	} {
		t.Run(field.name, func(t *testing.T) {
			if code := postAs(t, newTestServer(), field.target, field.body(field.limit)); code < 200 || code > 299 {
				t.Errorf("%d bytes is the limit and was refused with %d", field.limit, code)
			}
			for _, size := range []int{field.limit + 1, 100 * field.limit} {
				if code := postAs(t, newTestServer(), field.target, field.body(size)); code != http.StatusRequestEntityTooLarge && field.name != "check key hash" {
					t.Errorf("%d bytes was answered with %d, want 413", size, code)
				} else if code < 400 {
					t.Errorf("%d bytes was taken with %d", size, code)
				}
			}
		})
	}
}

// Space around a field is trimmed, but a trimmed Go string keeps the original in
// memory, so the length that counts is the one that arrived.
func TestSpaceAroundAFieldCountsAsLength(t *testing.T) {
	space := strings.Repeat(" ", 20_000)
	padded := func(value map[string]any, name string) map[string]any {
		value[name] = value[name].(string) + space
		return value
	}
	for name, request := range map[string]struct {
		target string
		body   any
	}{
		"prekey id":       {"/prekeys", map[string]any{"entries": []any{padded(oneTimeKey("opk", 160), "opkId")}}},
		"device key":      {"/prekeys", map[string]any{"deviceKey": "d" + space, "entries": []any{oneTimeKey("opk", 160)}}},
		"presence revoke": {"/presence/revoke", map[string]any{"ownerHash": "o" + space}},
		"profile purge":   {"/profile/purge", map[string]any{"purgeHash": "p" + space}},
		"message id":      {"/messages", padded(limitEnvelope("m"), "id")},
		"message payload": {"/messages", padded(limitEnvelope("m"), "encryptedPayload")},
		"ack id":          {"/acks", padded(limitAck("a"), "id")},
		"chunk id":        {"/attachments/chunks", padded(attachmentChunk("c", 0), "id")},
	} {
		t.Run(name, func(t *testing.T) {
			if code := postAs(t, newTestServer(), request.target, request.body); code != http.StatusRequestEntityTooLarge {
				t.Errorf("answered with %d, want 413", code)
			}
		})
	}
}

// One key over the limit refuses the batch. A client takes an accepted batch to
// mean that every key in it is here, so leaving one out would have it believe in
// a key nobody can claim.
func TestOnePrekeyOverTheLimitRefusesTheWholeBatch(t *testing.T) {
	server := newTestServer()
	status := func() int { return server.prekeys.Status(poolTag(ownerSecret), "") }

	batch := []any{oneTimeKey("a", 160), oneTimeKey("b", model.MaxPrekeyBytes+1), oneTimeKey("c", 160)}
	if code := postAs(t, server, "/prekeys", map[string]any{"entries": batch, "lastResort": oneTimeKey("last", 161)}); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("answered with %d, want 413", code)
	}
	if status() != 0 || server.prekeys.LastResortCount() != 0 || server.prekeys.BucketCount() != 0 {
		t.Fatal("a refused batch left something behind")
	}

	// And a refused last-resort key does not cost the one already held.
	if code := postAs(t, server, "/prekeys", map[string]any{"entries": []any{}, "lastResort": oneTimeKey("good", 161)}); code != http.StatusAccepted {
		t.Fatalf("an ordinary last-resort key was refused with %d", code)
	}
	postAs(t, server, "/prekeys", map[string]any{"entries": []any{oneTimeKey("d", 160)}, "lastResort": oneTimeKey("big", model.MaxLastResortPrekeyBytes+1)})
	if held, ok := server.prekeys.Claim(poolTag(ownerSecret), ""); !ok || held.OpkID != "good" {
		t.Fatalf("claimed %q after a refused publish, want the key that was there", held.OpkID)
	}
}

// The sizes themselves, as numbers and not as the constants: a post-quantum key
// with its id and signature is 2,250 bytes and has to fit where a reusable key
// goes, and nowhere else gets more room for it. Such a key has a pool of its own,
// so whatever happens to it, the pool beside it keeps working.
func TestAPostQuantumKeyFitsAsAReusablePrekey(t *testing.T) {
	const device, postQuantum = "device-key", "post-quantum:device-key"
	server := newTestServer()
	publish := func(deviceKey string, lastResort map[string]any, entries ...any) int {
		body := map[string]any{"deviceKey": deviceKey, "entries": append([]any{}, entries...)}
		if lastResort != nil {
			body["lastResort"] = lastResort
		}
		return postAs(t, server, "/prekeys", body)
	}
	ordinaryPoolIsWhole := func() {
		t.Helper()
		if held := server.prekeys.Status(poolTag(ownerSecret), device); held != 2 {
			t.Errorf("the ordinary pool holds %d prekeys, want 2", held)
		}
	}
	if code := publish(device, oneTimeKey("ordinary", 161), oneTimeKey("a", 160), oneTimeKey("b", 160)); code != http.StatusAccepted {
		t.Fatalf("an ordinary batch was refused with %d", code)
	}

	// Refused first, so that nothing is there for the refusal to fall back on.
	if code := publish(postQuantum, oneTimeKey("over", 3073)); code != http.StatusRequestEntityTooLarge {
		t.Errorf("3073 bytes was answered with %d, want 413", code)
	}
	if held, ok := server.prekeys.Claim(poolTag(ownerSecret), postQuantum); ok {
		t.Errorf("a refused key can be claimed: %q", held.OpkID)
	}
	ordinaryPoolIsWhole()

	for _, size := range []int{2250, 3072} {
		id := fmt.Sprint("size-", size)
		if code := publish(postQuantum, oneTimeKey(id, size)); code != http.StatusAccepted {
			t.Errorf("%d bytes was refused with %d", size, code)
			continue
		}
		// Handed out again and again, whole.
		for i := 0; i < 2; i++ {
			held, ok := server.prekeys.Claim(poolTag(ownerSecret), postQuantum)
			if !ok || held.OpkID != id || len(held.OpkID)+len(held.PublicKey)+len(held.Signature) != size {
				t.Errorf("claim %d of the %d byte key gave %q", i+1, size, held.OpkID)
			}
		}
	}
	ordinaryPoolIsWhole()

	// The other two limits have not moved.
	for size, want := range map[int]int{256: http.StatusAccepted, 257: http.StatusRequestEntityTooLarge} {
		if code := publish("other-device", nil, oneTimeKey("opk", size)); code != want {
			t.Errorf("a one-time prekey of %d bytes was answered with %d, want %d", size, code, want)
		}
	}
	for size, want := range map[int]int{384: http.StatusAccepted, 385: http.StatusRequestEntityTooLarge} {
		if code := publish(filler(size), nil, oneTimeKey("opk", 160)); code != want {
			t.Errorf("a device key of %d bytes was answered with %d, want %d", size, code, want)
		}
	}
}

// What a caller could do before the limits: a few hundred requests, each close to
// the body limit, and none of them needing more than the route asks for.
func TestManyOversizeRequestsLeaveNothingInMemory(t *testing.T) {
	big := filler(200_000)
	for name, request := range map[string]struct {
		target string
		body   func(i int) any
	}{
		"presence revoke": {"/presence/revoke", func(i int) any { return map[string]any{"ownerHash": fmt.Sprint(i, big)} }},
		"profile purge":   {"/profile/purge", func(i int) any { return map[string]any{"purgeHash": fmt.Sprint(i, big)} }},
		"prekeys": {"/prekeys", func(i int) any {
			return map[string]any{"deviceKey": fmt.Sprint(i, big), "entries": []any{oneTimeKey("opk", 160)}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			server := newTestServer()
			before := heapInUse()
			for i := 0; i < 150; i++ {
				postAs(t, server, request.target, request.body(i))
			}
			held := heapInUse() - before
			runtime.KeepAlive(server)
			if held > 2<<20 {
				t.Errorf("150 oversize requests left %d KiB in memory", held>>10)
			}
		})
	}
}

func heapInUse() int {
	var stats runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&stats)
	return int(stats.HeapAlloc)
}

// The largest records the app is able to make, from the way it builds its ids: a
// group membership notice that was retried and then repeated on a contact's
// relay, and the receipt that rejects it.
func TestTheLargestRecordsTheAppMakesAreTaken(t *testing.T) {
	const (
		me, you = "identity-0123456789abcdef01234567", "identity-89abcdef0123456789abcdef"
		micros  = "1798448400000000"
		hash    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	group := "group-" + me + "-" + micros
	notice := "membership-snapshot-" + group + "-9999-" + you
	delivery := "delivery-" + notice + "-" + you + "-retry-" + micros + "-99-xr~4"
	server := newTestServer()

	if code := postAs(t, server, "/messages", map[string]any{
		"id": delivery, "sender": me, "recipient": you, "encryptedPayload": "opaque",
		"contentType": "application/deechat.envelope+json", "keyId": "key-0123456789abcdef01234567-primary",
		"signature": filler(88), "recipientTag": poolTag(ownerSecret), "senderTag": filler(44),
		"metadata": map[string]string{"threadId": "thread-" + group, "outboxId": delivery, "messageId": notice, "purgeHash": hash},
	}); code != http.StatusAccepted {
		t.Errorf("the message was refused with %d", code)
	}
	if code := postAs(t, server, "/acks", map[string]any{
		"id": "ack-rejected-" + me + "-" + delivery + "~12345678", "messageId": delivery, "sender": me, "recipient": you,
		"type": model.AckRejected, "nodeId": filler(80), "signature": filler(88), "senderTag": filler(44), "reason": "recipient_cannot_open",
	}); code != http.StatusAccepted {
		t.Errorf("the receipt was refused with %d", code)
	}

	// Real prekeys: 28 + 44 + 88 bytes, and a device key of 216.
	batch := make([]any, 20)
	for i := range batch {
		batch[i] = oneTimeKey(fmt.Sprintf("%028d", i), 160)
	}
	if code := postAs(t, server, "/prekeys", map[string]any{"deviceKey": filler(216), "entries": batch, "lastResort": oneTimeKey("last", 161)}); code != http.StatusAccepted {
		t.Errorf("a batch of prekeys was refused with %d", code)
	}
	if held := server.prekeys.Status(poolTag(ownerSecret), filler(216)); held != 20 {
		t.Errorf("the pool holds %d prekeys, want 20", held)
	}
}
