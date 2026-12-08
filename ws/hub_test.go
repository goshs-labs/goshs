package ws

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// ─── classifyAndStore ─────────────────────────────────────────────────────────

func newTestHub() *Hub {
	return &Hub{
		clients:     make(map[*Client]bool),
		subscribers: make(map[chan []byte]bool),
		HTTPLog:     NewRingBuffer(100),
		DNSLog:      NewRingBuffer(100),
		SMTPLog:     NewRingBuffer(100),
		SMBLog:      NewRingBuffer(100),
		LDAPLog:     NewRingBuffer(100),
	}
}

// registerTestClient adds client to the hub the way Run() does on register,
// so sendCatchup treats it as live.
func registerTestClient(h *Hub, client *Client) {
	h.mu.Lock()
	h.clients[client] = true
	h.mu.Unlock()
}

func TestClassifyAndStore_HTTP(t *testing.T) {
	h := newTestHub()
	msg := []byte(`{"type":"http","path":"/"}`)
	h.classifyAndStore(msg)
	require.Equal(t, 1, len(h.HTTPLog.Last(10)))
	require.Equal(t, 0, len(h.DNSLog.Last(10)))
}

func TestClassifyAndStore_DNS(t *testing.T) {
	h := newTestHub()
	msg := []byte(`{"type":"dns","query":"example.com"}`)
	h.classifyAndStore(msg)
	require.Equal(t, 1, len(h.DNSLog.Last(10)))
	require.Equal(t, 0, len(h.HTTPLog.Last(10)))
}

func TestClassifyAndStore_SMTP(t *testing.T) {
	h := newTestHub()
	msg := []byte(`{"type":"smtp","from":"a@b.com"}`)
	h.classifyAndStore(msg)
	require.Equal(t, 1, len(h.SMTPLog.Last(10)))
}

func TestClassifyAndStore_SMB(t *testing.T) {
	h := newTestHub()
	msg := []byte(`{"type":"smb","file":"test.txt"}`)
	h.classifyAndStore(msg)
	require.Equal(t, 1, len(h.SMBLog.Last(10)))
}

func TestClassifyAndStore_LDAP(t *testing.T) {
	h := newTestHub()
	msg := []byte(`{"type":"ldap","auth":"admin"}`)
	h.classifyAndStore(msg)
	require.Equal(t, 1, len(h.LDAPLog.Last(10)))
}

func TestClassifyAndStore_Unknown(t *testing.T) {
	h := newTestHub()
	msg := []byte(`{"type":"unknown","x":"y"}`)
	h.classifyAndStore(msg)
	require.Equal(t, 0, len(h.HTTPLog.Last(10)))
	require.Equal(t, 0, len(h.DNSLog.Last(10)))
	require.Equal(t, 0, len(h.SMTPLog.Last(10)))
	require.Equal(t, 0, len(h.SMBLog.Last(10)))
	require.Equal(t, 0, len(h.LDAPLog.Last(10)))
}

func TestClassifyAndStore_InvalidJSON(t *testing.T) {
	h := newTestHub()
	h.classifyAndStore([]byte(`not json`))
	// Nothing added, no panic
	require.Equal(t, 0, len(h.HTTPLog.Last(10)))
}

func TestClassifyAndStore_MultipleEntries(t *testing.T) {
	h := newTestHub()
	for range 5 {
		h.classifyAndStore([]byte(`{"type":"http"}`))
	}
	require.Equal(t, 5, len(h.HTTPLog.Last(10)))
}

// ─── sendCatchup ─────────────────────────────────────────────────────────────

func TestSendCatchup_EmptyBuffers(t *testing.T) {
	h := newTestHub()
	client := &Client{send: make(chan []byte, 1)}
	registerTestClient(h, client)

	h.sendCatchup(client)

	select {
	case msg := <-client.send:
		var payload map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(msg, &payload))
		require.Equal(t, `"catchup"`, string(payload["type"]))
		require.Equal(t, "[]", string(payload["http"]))
		require.Equal(t, "[]", string(payload["dns"]))
		require.Equal(t, "[]", string(payload["smtp"]))
		require.Equal(t, "[]", string(payload["smb"]))
		require.Equal(t, "[]", string(payload["ldap"]))
	default:
		t.Fatal("sendCatchup did not send any message")
	}
}

func TestSendCatchup_WithEntries(t *testing.T) {
	h := newTestHub()
	h.HTTPLog.Add([]byte(`{"type":"http","path":"/a"}`))
	h.HTTPLog.Add([]byte(`{"type":"http","path":"/b"}`))
	h.DNSLog.Add([]byte(`{"type":"dns","query":"foo.com"}`))

	client := &Client{send: make(chan []byte, 1)}
	registerTestClient(h, client)
	h.sendCatchup(client)

	msg := <-client.send
	var payload map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(msg, &payload))

	var httpEntries []json.RawMessage
	require.NoError(t, json.Unmarshal(payload["http"], &httpEntries))
	require.Equal(t, 2, len(httpEntries))

	var dnsEntries []json.RawMessage
	require.NoError(t, json.Unmarshal(payload["dns"], &dnsEntries))
	require.Equal(t, 1, len(dnsEntries))
}

func TestSendCatchup_FullChannelDrops(t *testing.T) {
	h := newTestHub()
	// Non-buffered channel — send should not block, falls through the default
	client := &Client{send: make(chan []byte)}
	registerTestClient(h, client)
	require.NotPanics(t, func() { h.sendCatchup(client) })
}

// A client that was unregistered (and its send channel closed) before the
// catch-up goroutine ran must be skipped, not sent to: sending on the closed
// channel panicked the whole process.
func TestSendCatchup_UnregisteredClientSkipped(t *testing.T) {
	h := newTestHub()
	client := &Client{send: make(chan []byte, 1)}
	close(client.send)
	require.NotPanics(t, func() { h.sendCatchup(client) })
}

func TestSendCatchupRaw_RegisteredSubscriber(t *testing.T) {
	h := newTestHub()
	sub := make(chan []byte, 1)
	h.mu.Lock()
	h.subscribers[sub] = true
	h.mu.Unlock()

	h.sendCatchupRaw(sub)

	select {
	case msg := <-sub:
		var payload map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(msg, &payload))
		require.Equal(t, `"catchup"`, string(payload["type"]))
	default:
		t.Fatal("sendCatchupRaw did not send any message")
	}
}

func TestSendCatchupRaw_UnsubscribedSkipped(t *testing.T) {
	h := newTestHub()
	sub := make(chan []byte, 1)
	close(sub)
	require.NotPanics(t, func() { h.sendCatchupRaw(sub) })
}
