package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"deechat/chat-node/internal/admission"
	"deechat/chat-node/internal/checkkey"
	"deechat/chat-node/internal/model"
	"deechat/chat-node/internal/queue"
)

const (
	checkSecret = "bob-queue-secret-32-bytes-of-random"
	checkOwner  = "bob-owner-hash"
	checkKey    = "bob-check-key"
)

func post(t *testing.T, server *Server, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	request := requestJSON(t, http.MethodPost, target, body)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func registerKey(t *testing.T, server *Server, key, token string) *httptest.ResponseRecorder {
	t.Helper()
	headers := map[string]string{queueCapabilityHeader: checkSecret}
	if token != "" {
		headers[admissionHeader] = token
	}
	return post(t, server, "/queue/waiting/register",
		map[string]any{"keyHash": checkkey.HashKey(key), "ownerHash": checkOwner}, headers)
}

// check asks with nothing but the key, which is all a closed profile leaves out.
func check(t *testing.T, server *Server, key string) (int, bool, string) {
	t.Helper()
	recorder := post(t, server, "/queue/waiting", map[string]any{"key": key}, nil)
	var body map[string]any
	decodeResponse(t, recorder, &body)
	if recorder.Code == http.StatusOK && len(body) != 1 {
		t.Fatalf("the answer says more than one thing: %v", body)
	}
	waiting, _ := body["waiting"].(bool)
	code, _ := body["error"].(string)
	return recorder.Code, waiting, code
}

func taggedForBob(id string) model.MessageEnvelope {
	envelope := testEnvelope(id)
	envelope.RecipientTag = queue.TagForSecret(checkSecret)
	return envelope
}

// useClock replaces the key table with one on a clock the test moves.
func useClock(server *Server) *time.Time {
	at := time.Now().UTC()
	server.WithCheckKeys(checkkey.NewStore(0, func() time.Time { return at }))
	return &at
}

func TestACheckKeySaysWhetherAnythingIsWaiting(t *testing.T) {
	server := newTestServer()
	at := useClock(server)

	if recorder := registerKey(t, server, checkKey, ""); recorder.Code != http.StatusOK {
		t.Fatalf("register = %d %s", recorder.Code, recorder.Body.String())
	} else {
		var body struct {
			ExpiresAt time.Time `json:"expiresAt"`
		}
		decodeResponse(t, recorder, &body)
		if want := at.Add(checkkey.MaxLifetime).Truncate(time.Second); !body.ExpiresAt.Equal(want) {
			t.Fatalf("expiresAt = %v, want %v", body.ExpiresAt, want)
		}
	}
	if status, waiting, _ := check(t, server, checkKey); status != http.StatusOK || waiting {
		t.Fatalf("an empty queue = %d, waiting %v", status, waiting)
	}
	postMessageEnvelope(t, server, taggedForBob("msg-1"), http.StatusAccepted)
	if status, _, code := check(t, server, checkKey); status != http.StatusTooManyRequests || code != "check_too_soon" {
		t.Fatalf("a second check at once = %d %s, want 429", status, code)
	}
	*at = at.Add(checkkey.MinInterval)
	if status, waiting, _ := check(t, server, checkKey); status != http.StatusOK || !waiting {
		t.Fatalf("a queued message = %d, waiting %v", status, waiting)
	}
	if got := server.store.Stats().Messages; got != 1 {
		t.Fatalf("a check changed the queue: %d messages", got)
	}
}

func TestRegisteringNeedsTheQueueSecretAndTheCode(t *testing.T) {
	body := map[string]any{"keyHash": checkkey.HashKey(checkKey), "ownerHash": checkOwner}

	open := newTestServer()
	if recorder := post(t, open, "/queue/waiting/register", body, nil); recorder.Code != http.StatusUnauthorized ||
		errorCode(t, recorder) != "capability_required" {
		t.Errorf("without the queue secret = %d %s", recorder.Code, recorder.Body.String())
	}
	if recorder := post(t, open, "/queue/waiting/register", map[string]any{"keyHash": "x", "ownerHash": checkOwner},
		map[string]string{queueCapabilityHeader: checkSecret}); recorder.Code != http.StatusBadRequest {
		t.Errorf("a malformed hash = %d", recorder.Code)
	}

	gated, _ := newGatedServer(t, true)
	if recorder := registerKey(t, gated, checkKey, ""); recorder.Code != http.StatusUnauthorized ||
		errorCode(t, recorder) != "admission_required" {
		t.Errorf("without the code = %d %s", recorder.Code, recorder.Body.String())
	}
	if gated.checkKeys.Count()+open.checkKeys.Count() != 0 {
		t.Error("a refused registration was stored")
	}
}

func TestAKeyTakenByAnotherQueueIsRefused(t *testing.T) {
	server := newTestServer()
	registerKey(t, server, checkKey, "")
	recorder := post(t, server, "/queue/waiting/register",
		map[string]any{"keyHash": checkkey.HashKey(checkKey), "ownerHash": "somebody"},
		map[string]string{queueCapabilityHeader: "another-queue-secret"})
	if recorder.Code != http.StatusConflict || errorCode(t, recorder) != "check_key_taken" {
		t.Fatalf("= %d %s, want 409", recorder.Code, recorder.Body.String())
	}
}

func TestAnUnknownKeyIsToldSo(t *testing.T) {
	server := newTestServer()
	if status, _, code := check(t, server, "never registered"); status != http.StatusNotFound || code != "unknown_check_key" {
		t.Fatalf("= %d %s, want 404 unknown_check_key", status, code)
	}
	if recorder := post(t, server, "/queue/waiting", map[string]any{}, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("no key = %d, want 400", recorder.Code)
	}
}

func TestRevokingAnswersTheSameEitherWay(t *testing.T) {
	server := newTestServer()
	registerKey(t, server, checkKey, "")
	known := post(t, server, "/queue/waiting/revoke", map[string]any{"key": checkKey}, nil)
	unknown := post(t, server, "/queue/waiting/revoke", map[string]any{"key": checkKey}, nil)
	if known.Code != http.StatusOK || unknown.Code != known.Code || unknown.Body.String() != known.Body.String() {
		t.Fatalf("known %d %s, unknown %d %s", known.Code, known.Body, unknown.Code, unknown.Body)
	}
	if status, _, _ := check(t, server, checkKey); status != http.StatusNotFound {
		t.Fatalf("a revoked key = %d, want 404", status)
	}
}

func TestAProfilePurgeTakesTheCheckKey(t *testing.T) {
	server := newTestServer()
	registerKey(t, server, checkKey, "")
	post(t, server, "/profile/purge", map[string]any{"purgeHash": "somebody-else"}, nil)
	if server.checkKeys.Count() != 1 {
		t.Fatal("somebody else's purge took it")
	}
	post(t, server, "/profile/purge", map[string]any{"purgeHash": checkOwner}, nil)
	if server.checkKeys.Count() != 0 {
		t.Fatal("the key outlived its owner's purge")
	}
}

func TestAKeyEndsWhenALiveCodeIsWithdrawn(t *testing.T) {
	server, credentials := newGatedServer(t, true)
	token, _ := admitTestCircle(t, server, stewardCode)
	if recorder := registerKey(t, server, checkKey, token); recorder.Code != http.StatusOK {
		t.Fatalf("register = %d %s", recorder.Code, recorder.Body.String())
	}
	// Admitted once, and then answered with no session at all.
	if status, _, _ := check(t, server, checkKey); status != http.StatusOK {
		t.Fatalf("check = %d, want 200", status)
	}
	credentials.Replace([]admission.Credential{newTestCredential("K7M2QRVX8N4PJ0TWZC3HYB6D9G", 4)})
	if status, _, code := check(t, server, checkKey); status != http.StatusNotFound || code != "unknown_check_key" {
		t.Fatalf("after the code was withdrawn = %d %s, want 404", status, code)
	}
}

func TestAKeyDoesNotOutliveItsCode(t *testing.T) {
	server, credentials := newGatedServer(t, true)
	at := useClock(server)
	_, id := admission.KeyFromCode(stewardCode)
	credentials.Replace([]admission.Credential{{ID: id, Terms: admission.Terms{NotAfter: at.Add(72 * time.Hour)}}})
	token, _ := admitTestCircle(t, server, stewardCode)
	registerKey(t, server, checkKey, token)
	if status, _, _ := check(t, server, checkKey); status != http.StatusOK {
		t.Fatalf("check = %d, want 200", status)
	}
	*at = at.Add(72 * time.Hour)
	if status, _, _ := check(t, server, checkKey); status != http.StatusNotFound {
		t.Fatalf("after the code ended = %d, want 404", status)
	}
}

// The key sits outside the App Lock, so what it is worth everywhere else is the
// whole question. It is tried here in every place a secret goes.
func TestACheckKeyIsRefusedOnEveryOtherRoute(t *testing.T) {
	server, _ := newGatedServer(t, true)
	token, _ := admitTestCircle(t, server, stewardCode)
	registerKey(t, server, checkKey, token)
	postMessageWithAdmission(t, server, taggedForBob("msg-1"), token, http.StatusAccepted)

	asSession := map[string]string{admissionHeader: checkKey, queueCapabilityHeader: checkKey}
	asSecret := map[string]string{admissionHeader: token, queueCapabilityHeader: checkKey}
	for _, route := range []struct {
		method, target string
		body           any
	}{
		{http.MethodGet, "/messages?recipient=bob-route", nil},
		{http.MethodPost, "/messages", taggedForBob("msg-2")},
		{http.MethodGet, "/acks?sender=bob-route", nil},
		{http.MethodPost, "/acks", bobsAck()},
		{http.MethodPost, "/presence/heartbeat", model.PresenceHeartbeat{}},
		{http.MethodPost, "/presence/query", model.PresenceQuery{}},
		{http.MethodPost, "/prekeys", model.PrekeyPublish{}},
		{http.MethodGet, "/prekeys/claim?tag=bob-tag", nil},
		{http.MethodGet, "/prekeys/status", nil},
		{http.MethodPost, "/attachments/chunks", map[string]any{}},
		{http.MethodGet, "/attachments/chunks?recipient=bob-route&capability=" + checkKey, nil},
		{http.MethodPost, "/attachments/complete", map[string]any{"transferId": "t", "capability": checkKey}},
		{http.MethodPost, "/queue/waiting/register", map[string]any{"keyHash": checkkey.HashKey("next"), "ownerHash": checkOwner}},
	} {
		var request *http.Request
		if route.body == nil {
			request = httptest.NewRequest(route.method, route.target, nil)
		} else {
			request = requestJSON(t, route.method, route.target, route.body)
		}
		for name, value := range asSession {
			request.Header.Set(name, value)
		}
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusUnauthorized {
			t.Errorf("%s %s with a check key as the session = %d, want 401", route.method, route.target, recorder.Code)
		}
	}

	// With a real session of the same circle and the key as the queue secret:
	// neither reading nor deleting.
	request := httptest.NewRequest(http.MethodGet, "/messages?recipient=bob-route", nil)
	for name, value := range asSecret {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if strings.Contains(recorder.Body.String(), "msg-1") {
		t.Error("a check key read the queue")
	}
	if recorder := post(t, server, "/acks", bobsAck(), asSecret); recorder.Code != http.StatusForbidden {
		t.Errorf("a check key acknowledged a message: %d", recorder.Code)
	}
	post(t, server, "/profile/purge", map[string]any{"purgeHash": checkKey}, nil)
	post(t, server, "/presence/revoke", map[string]any{"ownerHash": checkKey}, nil)
	if got := server.store.Stats().Messages; got != 1 {
		t.Errorf("the queue holds %d messages after all of that, want 1", got)
	}
	if status, waiting, _ := check(t, server, checkKey); status != http.StatusOK || !waiting {
		t.Errorf("the key itself stopped working: %d, waiting %v", status, waiting)
	}
}

func bobsAck() model.AckRecord {
	return model.AckRecord{
		ID: "ack-1", MessageID: "msg-1", Sender: "alice-route", Recipient: "bob-route",
		Type: model.AckRecipientRead,
	}
}

func TestHealthSaysNothingAboutCheckKeys(t *testing.T) {
	server := newTestServer()
	registerKey(t, server, checkKey, "")
	if body := strings.ToLower(getWithAdmission(t, server, "/health", "").Body.String()); strings.Contains(body, "check") {
		t.Fatalf("/health mentions check keys: %s", body)
	}
}
