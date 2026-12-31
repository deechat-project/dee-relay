package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"deechat/chat-node/internal/checkkey"
	"deechat/chat-node/internal/model"
	"deechat/chat-node/internal/prekey"
	"deechat/chat-node/internal/presence"
	"deechat/chat-node/internal/queue"
)

// deploy/memory-ceiling.sh tells an operator how much memory to give the relay,
// from a size per record it writes down itself. A size that is too small is not
// a rounding error: the kernel stops the process at MemoryMax, and every queued
// message is gone. So the sizes are checked twice here. The limits the script
// names are the ones the code applies, and a store filled to those limits really
// does fit in what the script counts for it.

var scriptNumber = regexp.MustCompile(`(?m)^readonly ([A-Z_]+)=([0-9]+)$`)

func scriptNumbers(t *testing.T) map[string]int {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(moduleRoot(t), "deploy", "memory-ceiling.sh"))
	if err != nil {
		t.Fatalf("read the memory script: %v", err)
	}
	numbers := map[string]int{}
	for _, match := range scriptNumber.FindAllStringSubmatch(string(body), -1) {
		value, err := strconv.Atoi(match[2])
		if err != nil {
			t.Fatalf("%s=%s: %v", match[1], match[2], err)
		}
		numbers[match[1]] = value
	}
	return numbers
}

func TestTheMemoryScriptNamesTheLimitsTheCodeApplies(t *testing.T) {
	script := scriptNumbers(t)
	for name, applied := range map[string]int{
		"HASH_TEXT":          model.MaxHashBytes,
		"MESSAGE_TEXT":       model.MaxMessageTextBytes,
		"ACK_TEXT":           model.MaxAckTextBytes,
		"CHUNK_TEXT":         model.MaxChunkTextBytes,
		"PREKEY_TEXT":        model.MaxPrekeyBytes,
		"LAST_RESORT_TEXT":   model.MaxLastResortPrekeyBytes,
		"DEVICE_KEY_TEXT":    model.MaxDeviceKeyBytes,
		"PREKEYS_PER_BUCKET": prekey.MaxPerRecipient,
		"PRESENCE_RECORDS":   presence.MaxRecords,
		"CHECK_KEYS":         checkkey.MaxKeys,
	} {
		counted, named := script[name]
		if !named {
			t.Errorf("deploy/memory-ceiling.sh no longer names %s", name)
		} else if counted != applied {
			t.Errorf("deploy/memory-ceiling.sh counts %s=%d and the code allows %d", name, counted, applied)
		}
	}
}

// heapOf is what the value build returns keeps in memory.
func heapOf(build func() any) int {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&before)
	held := build()
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(held)
	return int(after.HeapAlloc) - int(before.HeapAlloc)
}

// text is n bytes that no other string shares, starting with a name.
func text(n int, format string, args ...any) string {
	name := fmt.Sprintf(format, args...)
	return name + strings.Repeat("x", n-len(name))
}

func TestAFullStoreFitsInWhatTheScriptCounts(t *testing.T) {
	script := scriptNumbers(t)
	const records = 2000
	const payload = 1024
	now := time.Now().UTC()

	// The two ids are as long as they may be, because the pair quota holds them
	// twice. What is left of the text goes into the id and the metadata.
	message := func(i int) model.MessageEnvelope {
		envelope := model.MessageEnvelope{
			ID:               text(200, "message-%d", i),
			Sender:           text(model.MaxRoutingIDBytes, "from-%d", i),
			Recipient:        text(model.MaxRoutingIDBytes, "to-%d", i),
			EncryptedPayload: text(payload, "payload-%d", i),
			RecipientTag:     text(43, "rt-%d", i),
			SenderTag:        text(43, "st-%d", i),
			Metadata:         map[string]string{"purgeHash": text(64, "purge-%d", i)},
		}
		for k := 1; k < model.MaxMessageMetadata; k++ {
			envelope.Metadata[fmt.Sprintf("name-%d-%d", i, k)] = text(32, "%d-%d", i, k)
		}
		used := len(envelope.ID) + len(envelope.Sender) + len(envelope.Recipient) + len(envelope.RecipientTag) + len(envelope.SenderTag)
		for name, value := range envelope.Metadata {
			used += len(name) + len(value)
		}
		envelope.Signature = text(model.MaxMessageTextBytes-used, "s-%d", i)
		return envelope
	}

	for _, store := range []struct {
		name    string
		counted int
		build   func() any
	}{
		{
			// Each message brings its own node_received ack, so this is both.
			name:    "messages and the acks they bring",
			counted: records * (payload + script["MESSAGE_TEXT"] + script["MESSAGE_OVERHEAD"] + script["ACK_TEXT"] + script["ACK_OVERHEAD"]),
			build: func() any {
				s := queue.NewStore(queue.StoreConfig{MaxMessages: records, MaxAcks: 2 * records})
				for i := 0; i < records; i++ {
					if _, err := s.AddMessage(message(i), "node"); err != nil {
						t.Fatalf("message %d at the limit was refused: %v", i, err)
					}
				}
				return s
			},
		},
		{
			name:    "acks",
			counted: records * (script["ACK_TEXT"] + script["ACK_OVERHEAD"]),
			build: func() any {
				s := queue.NewStore(queue.StoreConfig{MaxMessages: 1, MaxAcks: records + 1})
				for i := 0; i < records; i++ {
					ack := model.AckRecord{
						ID: text(300, "ack-%d", i), MessageID: text(224, "message-%d", i),
						Sender: text(model.MaxRoutingIDBytes, "from-%d", i), Recipient: text(100, "to-%d", i),
						Type: model.AckRecipientRead, Signature: text(100, "sig-%d", i), SenderTag: text(44, "st-%d", i),
						Reason: text(queue.MaxAckReasonBytes, "r-%d", i),
					}
					if err := s.AddAck(ack, ""); err != nil {
						t.Fatalf("ack %d at the limit was refused: %v", i, err)
					}
				}
				return s
			},
		},
		{
			name:    "purges",
			counted: records * script["PURGE_BYTES"],
			build: func() any {
				s := queue.NewStore(queue.StoreConfig{MaxPurges: records})
				for i := 0; i < records; i++ {
					s.PurgeOwner(text(model.MaxHashBytes, "purge-%d", i))
				}
				return s
			},
		},
		{
			name:    "presence",
			counted: script["PRESENCE_TABLES"] * records * script["PRESENCE_BYTES"],
			build: func() any {
				s := presence.NewStore(records, 0, nil)
				for i := 0; i < records; i++ {
					s.Revoke(text(model.MaxHashBytes, "gone-%d", i))
					if !s.HeartbeatWithGrant(model.PresenceHeartbeat{
						OwnerHash: text(model.MaxHashBytes, "owner-%d", i),
						GrantHash: text(model.MaxHashBytes, "grant-%d", i),
						ExpiresAt: now.Add(4 * time.Minute),
					}, presence.Grant{Caller: text(47, "tag:%d", i)}) {
						t.Fatalf("heartbeat %d at the limit was refused", i)
					}
				}
				return s
			},
		},
		{
			name:    "check keys",
			counted: records * script["CHECK_KEY_BYTES"],
			build: func() any {
				s := checkkey.NewStore(records, nil)
				for i := 0; i < records; i++ {
					if _, err := s.Register(checkkey.Registration{
						KeyHash:   checkkey.HashKey(strconv.Itoa(i)),
						QueueTag:  text(43, "tag-%d", i),
						OwnerHash: text(model.MaxHashBytes, "owner-%d", i),
					}); err != nil {
						t.Fatalf("check key %d at the limit was refused: %v", i, err)
					}
				}
				return s
			},
		},
		{
			// Published twice and claimed down in between, because a pool that has
			// been in use may hold on to more than one that was only filled.
			name: "prekey pools",
			counted: 50 * (script["PREKEYS_PER_BUCKET"]*(script["PREKEY_TEXT"]+script["PREKEY_OVERHEAD"]) +
				script["LAST_RESORT_TEXT"] + script["DEVICE_KEY_TEXT"] + script["POOL_OVERHEAD"]),
			build: func() any {
				s := prekey.NewStoreWithLimits(prekey.Limits{ClaimBurst: 1000}, nil)
				for pool := 0; pool < 50; pool++ {
					owner, device := text(43, "owner-%d", pool), text(model.MaxDeviceKeyBytes, "device-%d", pool)
					for round := 0; round < 2; round++ {
						// Lengths just over a size Go hands out, so that each string takes the
						// most memory it can for its length.
						value := model.PrekeyPublish{DeviceKey: device, LastResort: &model.PrekeyEntry{
							OpkID: text(49, "last-%d-%d", pool, round), PublicKey: text(2689, "pub-%d", pool),
							Signature: text(model.MaxLastResortPrekeyBytes-49-2689, "sig-%d", pool),
						}}
						for i := 0; i < prekey.MaxPerRecipient; i++ {
							value.Entries = append(value.Entries, model.PrekeyEntry{
								OpkID: text(49, "%d-%d-%d", pool, round, i), PublicKey: text(97, "pub-%d-%d", pool, i), Signature: text(110, "sig-%d-%d", pool, i),
							})
						}
						if _, ok := s.Publish(owner, value); !ok {
							t.Fatalf("pool %d at the limit was refused", pool)
						}
						for i := 0; round == 0 && i < prekey.MaxPerRecipient-1; i++ {
							s.Claim(owner, device)
						}
					}
				}
				return s
			},
		},
	} {
		t.Run(store.name, func(t *testing.T) {
			held := heapOf(store.build)
			t.Logf("holds %d bytes, counted %d (%d%%)", held, store.counted, 100*held/max(store.counted, 1))
			if held > store.counted {
				t.Errorf("a full store holds %d bytes and deploy/memory-ceiling.sh counts %d", held, store.counted)
			}
		})
	}
}
