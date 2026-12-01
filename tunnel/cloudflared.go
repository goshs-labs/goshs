package tunnel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"goshs.de/goshs/v2/logger"
)

var trycloudflareURL = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

// runCloudflared runs `cloudflared tunnel --url ...` (a Cloudflare "quick
// tunnel": no account, random *.trycloudflare.com URL) and restarts it with
// backoff whenever it exits, until ctx is cancelled.
func runCloudflared(ctx context.Context, bin, localIP string, localPort int, useTLS bool, onURL func(string)) error {
	backoff := 2 * time.Second
	for {
		started := time.Now()
		err := cloudflaredOnce(ctx, bin, localIP, localPort, useTLS, onURL)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(started) > time.Minute {
			backoff = 2 * time.Second // it was healthy for a while; retry fast
		}
		logger.Warnf("tunnel: cloudflared: %v — restarting in %s", err, backoff)
		if err := sleepCtx(ctx, backoff); err != nil {
			return err
		}
		backoff = min(backoff*2, 2*time.Minute)
	}
}

// cloudflaredArgs builds the quick-tunnel command line. A TLS-enabled goshs
// usually runs a self-signed certificate, so origin verification is skipped;
// the public leg is still TLS-terminated by Cloudflare.
func cloudflaredArgs(localIP string, localPort int, useTLS bool) []string {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	args := []string{"tunnel", "--no-autoupdate", "--url", fmt.Sprintf("%s://%s", scheme, joinHostPort(localIP, localPort))}
	if useTLS {
		args = append(args, "--no-tls-verify")
	}
	return args
}

func cloudflaredOnce(ctx context.Context, bin, localIP string, localPort int, useTLS bool, onURL func(string)) error {
	cmd := exec.CommandContext(ctx, bin, cloudflaredArgs(localIP, localPort, useTLS)...)
	setChildAttrs(cmd)
	// cloudflared logs (including the URL) to stderr.
	out, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	url := scanCloudflared(out, onURL)
	_, _ = io.Copy(io.Discard, out)
	err = cmd.Wait()
	if url == "" {
		return fmt.Errorf("exited before providing a URL (%v)", err)
	}
	return fmt.Errorf("exited (%v)", err)
}

// scanCloudflared reads cloudflared's log output, calls onURL once the tunnel
// is actually routable and returns the URL it found ("" if none).
func scanCloudflared(r io.Reader, onURL func(string)) string {
	var tail []string // last lines, reported if it dies before giving a URL
	url, announced := "", false
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		logger.Debugf("tunnel: cloudflared: %s", line)
		switch {
		case url == "":
			if u := trycloudflareURL.FindString(line); u != "" {
				url = u
				continue
			}
			tail = append(tail, line)
			if len(tail) > 5 {
				tail = tail[1:]
			}
		case !announced && strings.Contains(line, "Registered tunnel connection"):
			// Only now is the edge actually routing to us. Announcing earlier
			// invites lookups before the DNS record exists, and resolvers
			// then cache the NXDOMAIN.
			announced = true
			onURL(url)
			logger.Infof("tunnel: if the URL doesn't resolve yet, give DNS a minute (or flush your resolver cache)")
		case strings.Contains(line, " ERR "):
			logger.Warnf("tunnel: cloudflared: %s", line)
		}
	}
	if url == "" {
		for _, l := range tail {
			logger.Warnf("tunnel: cloudflared: %s", l)
		}
	}
	return url
}
