package httpapi

import (
	"errors"
	"net/http"
	"time"

	"deechat/chat-node/internal/checkkey"
)

// The check key routes, for an app that has another profile open:
//
//	POST /queue/waiting/register { keyHash, ownerHash } → { expiresAt }
//	POST /queue/waiting          { key }                → { waiting }
//	POST /queue/waiting/revoke   { key }                → { revoked }
//
// Only the first is gated and needs the queue secret. The other two take the key
// and nothing else, because the app has nothing else while the profile is locked.
// The key is in the body for the reason the queue capability is in a header: a
// URL lands in every proxy access log.

func (s *Server) handleRegisterCheckKey(w http.ResponseWriter, r *http.Request) {
	grant, admitted := s.admit(w, r)
	if !admitted {
		return
	}
	owner, ok := s.queueSubject(w, r)
	if !ok {
		return
	}
	var value struct {
		KeyHash   string `json:"keyHash"`
		OwnerHash string `json:"ownerHash"`
	}
	if err := decodeJSON(r, &value); err != nil {
		writeDecodeError(w, err, "invalid_json", err.Error())
		return
	}
	registration := checkkey.Registration{
		KeyHash: value.KeyHash, QueueTag: owner, OwnerHash: value.OwnerHash,
	}
	if grant.Admitted() {
		registration.NotAfter = grant.Terms.NotAfter
		registration.Withdrawable = true
		registration.Withdrawals = grant.Withdrawals
	}
	expiresAt, err := s.checkKeys.Register(registration)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"expiresAt": expiresAt.Format(time.RFC3339)})
	case errors.Is(err, checkkey.ErrTaken):
		writeError(w, http.StatusConflict, "check_key_taken", "this check key belongs to another queue; mint a new one")
	default:
		writeError(w, http.StatusBadRequest, "invalid_check_key", "keyHash and ownerHash are required")
	}
}

// handleQueueWaiting is ungated because a member registered the key while
// admitted, and the key ends with the code it was registered under. It meters
// itself: one answer per key every few seconds, from an index rather than a walk.
func (s *Server) handleQueueWaiting(w http.ResponseWriter, r *http.Request) {
	key, ok := decodeCheckKey(w, r)
	if !ok {
		return
	}
	queueTag, err := s.checkKeys.Answer(key, s.admissions.Withdrawals())
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"waiting": s.store.HasWaiting(queueTag, time.Now())})
	case errors.Is(err, checkkey.ErrTooSoon):
		writeError(w, http.StatusTooManyRequests, "check_too_soon", "this check key was answered moments ago")
	default:
		writeError(w, http.StatusNotFound, "unknown_check_key", "this relay does not know that check key")
	}
}

// handleRevokeCheckKey is ungated for the reason /profile/purge is: it only ever
// removes something. It answers the same whether or not the key was known.
func (s *Server) handleRevokeCheckKey(w http.ResponseWriter, r *http.Request) {
	key, ok := decodeCheckKey(w, r)
	if !ok {
		return
	}
	s.checkKeys.Revoke(key)
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func decodeCheckKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	var value struct {
		Key string `json:"key"`
	}
	if err := decodeJSON(r, &value); err != nil || value.Key == "" {
		writeDecodeError(w, err, "invalid_check_key", "key is required")
		return "", false
	}
	return value.Key, true
}
