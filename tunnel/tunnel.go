// Package tunnel exposes the local HTTP server on a public HTTPS URL without
// any port forwarding or account:
//
//   - Cloudflare quick tunnel, when the cloudflared binary is installed (fast).
//   - localhost.run over SSH otherwise (built in, but throttled on the free tier).
package tunnel

import (
	"context"
	"os/exec"
	"time"

	"goshs.de/goshs/v2/logger"
)

// CloudflaredDownloadURL is where users can get the cloudflared binary.
const CloudflaredDownloadURL = "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"

// Run keeps a tunnel to localIP:localPort open until ctx is cancelled,
// reconnecting when it drops. onURL is called with each new public URL (free
// tunnels get a new URL on every connect). useTLS means the local server
// speaks HTTPS. Run returns ctx.Err() once cancelled, or a fatal error such as
// a localhost.run host key mismatch (*HostKeyMismatchError).
func Run(ctx context.Context, localIP string, localPort int, useTLS bool, knownHostsFile string, onURL func(string)) error {
	if localIP == "" || localIP == "0.0.0.0" || localIP == "::" {
		localIP = "127.0.0.1"
	}
	if bin, err := exec.LookPath("cloudflared"); err == nil {
		logger.Infof("tunnel: using Cloudflare quick tunnel (%s)", bin)
		return runCloudflared(ctx, bin, localIP, localPort, useTLS, onURL)
	}
	logger.Warnf("tunnel: cloudflared not found — falling back to localhost.run, which is free but slow (first page load can take a minute)")
	logger.Warnf("tunnel: for a fast tunnel, install cloudflared: %s", CloudflaredDownloadURL)
	if useTLS {
		logger.Warnf("tunnel: localhost.run terminates TLS and forwards plain HTTP, which a TLS-enabled goshs (-s) cannot answer; install cloudflared or drop -s")
	}
	return runLocalhostRun(ctx, localIP, localPort, knownHostsFile, onURL)
}

// sleepCtx waits for d or until ctx is cancelled, whichever comes first.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
