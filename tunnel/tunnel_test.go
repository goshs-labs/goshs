package tunnel

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCloudflaredArgs(t *testing.T) {
	require.Equal(t,
		[]string{"tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:8000"},
		cloudflaredArgs("127.0.0.1", 8000, false))
	require.Equal(t,
		[]string{"tunnel", "--no-autoupdate", "--url", "https://[::1]:8443", "--no-tls-verify"},
		cloudflaredArgs("::1", 8443, true))
}

func TestScanCloudflared_AnnouncesOnlyWhenRegistered(t *testing.T) {
	logs := strings.Join([]string{
		"2026-12-01T08:00:00Z INF Requesting new quick Tunnel on trycloudflare.com...",
		"2026-12-01T08:00:01Z INF |  https://brave-otter-tunnel-x1.trycloudflare.com                    |",
		"2026-12-01T08:00:02Z INF Starting metrics server",
		"2026-12-01T08:00:03Z INF Registered tunnel connection connIndex=0 location=fra01",
		"2026-12-01T08:00:04Z INF Registered tunnel connection connIndex=1 location=fra02",
	}, "\n")
	var got []string
	url := scanCloudflared(strings.NewReader(logs), func(u string) { got = append(got, u) })
	require.Equal(t, "https://brave-otter-tunnel-x1.trycloudflare.com", url)
	require.Equal(t, []string{url}, got, "announced exactly once")
}

func TestScanCloudflared_NoRegistrationNoAnnounce(t *testing.T) {
	logs := "INF |  https://abc.trycloudflare.com  |\nERR failed to connect\n"
	called := false
	url := scanCloudflared(strings.NewReader(logs), func(string) { called = true })
	require.Equal(t, "https://abc.trycloudflare.com", url)
	require.False(t, called, "URL must not be announced before the edge routes to us")
}

func TestScanCloudflared_NoURL(t *testing.T) {
	url := scanCloudflared(strings.NewReader("ERR boom\n"), func(string) { t.Fatal("unexpected") })
	require.Empty(t, url)
}

func TestScanLocalhostRunEvents(t *testing.T) {
	stream := strings.Join([]string{
		"welcome banner",
		`{"type":"localhost.run.tunnel.registered","data":{"address":"abc123.lhr.life"}}`,
		`{"type":"localhost.run.tunnel.other","data":{"address":"ignored.lhr.life"}}`,
		`{not json`,
		`{"type":"localhost.run.tunnel.registered","data":{"address":""}}`,
		`{"type":"localhost.run.tunnel.registered","data":{"address":"def456.lhr.life"}}`,
	}, "\n")
	var got []string
	scanLocalhostRunEvents(strings.NewReader(stream), func(u string) { got = append(got, u) })
	require.Equal(t, []string{"https://abc123.lhr.life", "https://def456.lhr.life"}, got)
}

func TestSleepCtx(t *testing.T) {
	require.NoError(t, sleepCtx(context.Background(), time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, sleepCtx(ctx, time.Hour), context.Canceled)
}
