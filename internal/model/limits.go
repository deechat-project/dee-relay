package model

// The longest text this relay holds in the fields a caller may size.
//
// Every store here caps how many records it holds, and deploy/memory-ceiling.sh
// turns those counts into the MemoryMax a host is given. That only works while
// one record has a largest size. A field with no limit of its own is held to the
// request body limit instead, which is hundreds of times what the script counts,
// and on a relay whose queues are in memory an overrun does not lose one record,
// it loses all of them.
//
// Each limit is measured on what arrived, before any space around it is trimmed:
// a trimmed Go string still keeps the whole original in memory.
//
// Constants and not knobs. The script names the same numbers, and
// internal/audit/counted_memory_test.go fails when the two differ or when a full
// store is larger than the script says.
const (
	// MaxHashBytes bounds an owner, grant or purge hash.
	MaxHashBytes = 128
	// MaxRoutingIDBytes bounds a sender and a recipient. They have a limit of
	// their own because the per-pair quota keeps a second copy of the two.
	MaxRoutingIDBytes = 256
	// MaxMessageTextBytes bounds everything in an envelope beside its payload,
	// metadata names included. The payload has DEE_NODE_MAX_PAYLOAD_BYTES.
	MaxMessageTextBytes = 1536
	// MaxMessageMetadata is how many metadata entries one envelope may carry.
	// Clients send four.
	MaxMessageMetadata = 8
	// MaxAckTextBytes bounds everything in an ack but its reason, which is cut
	// down on its own (see queue.MaxAckReasonBytes).
	MaxAckTextBytes = 1024
	// MaxChunkTextBytes bounds the ids beside an attachment chunk's payload. The
	// payload has DEE_NODE_MAX_CHUNK_BYTES.
	MaxChunkTextBytes = 1024
	// MaxPrekeyBytes bounds the id, key and signature of a one-time prekey.
	MaxPrekeyBytes = 256
	// MaxLastResortPrekeyBytes is larger because a device has one of these and
	// not a hundred, and so it is the one that can afford a post-quantum key: the
	// largest of those is 2,250 bytes with its id and signature.
	MaxLastResortPrekeyBytes = 3072
	// MaxDeviceKeyBytes bounds the device a prekey pool is named after.
	MaxDeviceKeyBytes = 384
)

// Fits reports whether everything beside the payload is within its limit.
func (e MessageEnvelope) Fits() bool {
	if len(e.Sender) > MaxRoutingIDBytes || len(e.Recipient) > MaxRoutingIDBytes || len(e.Metadata) > MaxMessageMetadata {
		return false
	}
	text := len(e.ID) + len(e.Sender) + len(e.Recipient) + len(e.ContentType) + len(e.KeyID) +
		len(e.Signature) + len(e.RecipientTag) + len(e.SenderTag)
	for name, value := range e.Metadata {
		text += len(name) + len(value)
	}
	return text <= MaxMessageTextBytes
}

// Fits reports whether an ack is within its limit. Its RecipientTag is not
// counted, because the relay throws away the one that arrives.
func (a AckRecord) Fits() bool {
	return len(a.ID)+len(a.MessageID)+len(a.Sender)+len(a.Recipient)+len(a.NodeID)+
		len(a.Signature)+len(a.SenderTag) <= MaxAckTextBytes
}

// Fits reports whether every prekey in the batch, and the device it is for, is
// within its limit.
func (p PrekeyPublish) Fits() bool {
	if len(p.DeviceKey) > MaxDeviceKeyBytes || (p.LastResort != nil && p.LastResort.textBytes() > MaxLastResortPrekeyBytes) {
		return false
	}
	for _, entry := range p.Entries {
		if entry.textBytes() > MaxPrekeyBytes {
			return false
		}
	}
	return true
}

func (e PrekeyEntry) textBytes() int { return len(e.OpkID) + len(e.PublicKey) + len(e.Signature) }

// Fits reports whether both hashes are within their limit.
func (h PresenceHeartbeat) Fits() bool {
	return len(h.OwnerHash) <= MaxHashBytes && len(h.GrantHash) <= MaxHashBytes
}
