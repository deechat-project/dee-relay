package httpapi

import (
	"net/http"
	"testing"

	"deechat/chat-node/internal/queue"
)

const appliedSecret = "alice-queue-secret-32-bytes-of-random"

func reportApplied(t *testing.T, server *Server, secret string, body any) (int, string) {
	t.Helper()
	var headers map[string]string
	if secret != "" {
		headers = map[string]string{queueCapabilityHeader: secret}
	}
	recorder := post(t, server, "/acks/applied", body, headers)
	return recorder.Code, recorder.Body.String()
}

func TestAReportedAckIsNoLongerServed(t *testing.T) {
	server := newTestServer()
	envelope := testEnvelope("msg-1")
	envelope.SenderTag = queue.TagForSecret(appliedSecret)
	postMessageEnvelope(t, server, envelope, http.StatusAccepted)
	served := func() int { return len(fetchAcks(t, server, envelope.Sender, appliedSecret)) }
	if served() != 1 {
		t.Fatal("the relay's own receipt is not served to begin with")
	}
	ids := map[string]any{"ids": []string{"msg-1:node_received"}}

	if status, body := reportApplied(t, server, "", ids); status != http.StatusUnauthorized {
		t.Fatalf("no secret = %d %s, want 401 on an open relay too", status, body)
	}
	// Somebody else's secret and an id nobody holds are answered as a real
	// report is, or the route would say which acks exist.
	_, wrong := reportApplied(t, server, "somebody-elses-secret", ids)
	_, unknown := reportApplied(t, server, appliedSecret, map[string]any{"ids": []string{"no-such-ack"}})
	if served() != 1 {
		t.Fatal("an unproved report hid the ack")
	}
	status, right := reportApplied(t, server, appliedSecret, ids)
	if status != http.StatusOK || right != wrong || right != unknown {
		t.Fatalf("answers differ: %d %q, wrong secret %q, unknown id %q", status, right, wrong, unknown)
	}
	if served() != 0 {
		t.Fatal("still served after its sender reported it")
	}
}

func TestAnAppliedReportIsBounded(t *testing.T) {
	server := newTestServer()
	for name, body := range map[string]any{
		"empty":         map[string]any{"ids": []string{}},
		"too many":      map[string]any{"ids": make([]string, maxAppliedAcks+1)},
		"unknown field": map[string]any{"ids": []string{"a"}, "applied": true},
	} {
		if status, answer := reportApplied(t, server, appliedSecret, body); status != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", name, status, answer)
		}
	}
	if status, answer := reportApplied(t, server, appliedSecret, map[string]any{"ids": make([]string, maxAppliedAcks)}); status != http.StatusOK {
		t.Errorf("a full report = %d %s, want 200", status, answer)
	}
}
