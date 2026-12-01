package tunnel

// localhost.run: SSH reverse tunnel, built in (no extra binary), but the free
// tier is bandwidth-throttled.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"goshs.de/goshs/v2/logger"
)

const localhostRunServer = "localhost.run:22"

// HostKeyMismatchError is returned when localhost.run presents a host key
// that differs from the pinned one in known_hosts (possible MITM). Fatal.
type HostKeyMismatchError struct {
	Hostname       string
	KnownHostsFile string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf(
		"ssh: host key mismatch for %s — possible MITM attack. "+
			"If localhost.run legitimately rotated its key, delete %s and reconnect",
		e.Hostname, e.KnownHostsFile,
	)
}

type closeWriter interface {
	CloseWrite() error
}

// runLocalhostRun keeps a localhost.run tunnel open, reconnecting with
// backoff. It returns on a host key mismatch or once ctx is cancelled.
func runLocalhostRun(ctx context.Context, localIP string, localPort int, knownHostsFile string, onURL func(string)) error {
	backoff := 2 * time.Second
	for {
		started := time.Now()
		err := localhostRunSession(ctx, localIP, localPort, knownHostsFile, onURL)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var mismatch *HostKeyMismatchError
		if errors.As(err, &mismatch) {
			return err
		}
		if time.Since(started) > time.Minute {
			backoff = 2 * time.Second // it was healthy for a while; retry fast
		}
		logger.Warnf("tunnel: localhost.run: %v — reconnecting in %s", err, backoff)
		if err := sleepCtx(ctx, backoff); err != nil {
			return err
		}
		backoff = min(backoff*2, 2*time.Minute)
	}
}

// localhostRunSession runs one tunnel connection until it drops or ctx ends.
func localhostRunSession(ctx context.Context, localIP string, localPort int, knownHostsFile string, onURL func(string)) error {
	hostKeyCb, err := buildTOFUCallback(knownHostsFile)
	if err != nil {
		return fmt.Errorf("setting up host key verification: %w", err)
	}

	client, err := ssh.Dial("tcp", localhostRunServer, &ssh.ClientConfig{
		User:            "nokey",
		Auth:            []ssh.AuthMethod{ssh.Password("")},
		HostKeyCallback: hostKeyCb,
		Timeout:         10 * time.Second,
		BannerCallback:  func(string) error { return nil },
	})
	if err != nil {
		return fmt.Errorf("connecting to localhost.run: %w", err)
	}
	defer func() { _ = client.Close() }()

	// Tear the connection down when ctx ends; that closes chanCh below.
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	// Register for forwarded-tcpip BEFORE the forward request: channels can
	// arrive as soon as it is accepted.
	chanCh := client.HandleChannelOpen("forwarded-tcpip")
	if chanCh == nil {
		return errors.New("could not register forwarded-tcpip handler")
	}

	// Send tcpip-forward directly instead of client.Listen() to avoid its
	// bind-address matching.
	ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(struct {
		BindAddr string
		BindPort uint32
	}{"localhost", 80}))
	if err != nil || !ok {
		return fmt.Errorf("tcpip-forward request failed: %v", err)
	}

	// Ask localhost.run for machine-readable events instead of its
	// full-screen terminal UI (scraping that UI for the URL broke when
	// localhost.run changed its output). A "tunnel.registered" event carries
	// the public address; free domains rotate, which arrives as a new event.
	sess, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("opening session: %w", err)
	}
	defer func() { _ = sess.Close() }()
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return fmt.Errorf("opening session output: %w", err)
	}
	// Not sess.Start(): localhost.run never answers the exec request, and
	// Start blocks waiting for that reply. Fire it without want-reply.
	if _, err := sess.SendRequest("exec", false, ssh.Marshal(struct{ Command string }{"--output json"})); err != nil {
		return fmt.Errorf("starting session: %w", err)
	}

	urlCh := make(chan string, 1)
	go func() {
		found := false
		scanLocalhostRunEvents(stdout, func(url string) {
			if !found {
				urlCh <- url
				found = true
			} else {
				onURL(url) // domain rotated
			}
		})
	}()

	select {
	case url := <-urlCh:
		onURL(url)
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(20 * time.Second):
		return errors.New("timed out waiting for tunnel URL")
	}

	// Forward connections until the SSH connection dies (chanCh closes).
	for newChan := range chanCh {
		ch, reqs, err := newChan.Accept()
		if err != nil {
			logger.Debugf("tunnel: accepting channel failed: %v", err)
			continue
		}
		go ssh.DiscardRequests(reqs)
		go proxy(ch, localIP, localPort)
	}
	return errors.New("connection closed")
}

// scanLocalhostRunEvents reads localhost.run's `--output json` event stream
// and calls onURL with the public URL of every tunnel.registered event.
func scanLocalhostRunEvents(r io.Reader, onURL func(string)) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20) // events embed a QR code
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var evt struct {
			Type string `json:"type"`
			Data struct {
				Address string `json:"address"`
			} `json:"data"`
		}
		if json.Unmarshal([]byte(line), &evt) != nil ||
			!strings.HasSuffix(evt.Type, ".tunnel.registered") || evt.Data.Address == "" {
			continue
		}
		onURL("https://" + evt.Data.Address)
	}
}

func buildTOFUCallback(knownHostsFile string) (ssh.HostKeyCallback, error) {
	// Create the file if it does not exist yet.
	f, err := os.OpenFile(knownHostsFile, os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", knownHostsFile, err)
	}
	_ = f.Close()

	cb, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", knownHostsFile, err)
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := cb(hostname, remote, key)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			return err
		}
		if len(keyErr.Want) > 0 {
			// Host is known but presented a different key — abort.
			return &HostKeyMismatchError{Hostname: hostname, KnownHostsFile: knownHostsFile}
		}

		// Unknown host — trust on first use: pin the key and warn.
		f, err := os.OpenFile(knownHostsFile, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("writing to %s: %w", knownHostsFile, err)
		}
		defer func() { _ = f.Close() }()
		if _, err := fmt.Fprintln(f, knownhosts.Line([]string{hostname}, key)); err != nil {
			return fmt.Errorf("writing to %s: %w", knownHostsFile, err)
		}
		logger.Warnf("tunnel: pinned new host key for %s (%s) in %s", hostname, ssh.FingerprintSHA256(key), knownHostsFile)
		logger.Warnf("tunnel: verify with: ssh-keyscan localhost.run 2>/dev/null | ssh-keygen -l -f -")
		return nil
	}, nil
}

func joinHostPort(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func proxy(remote ssh.Channel, localIP string, localPort int) {
	defer func() { _ = remote.Close() }()
	local, err := net.DialTimeout("tcp", joinHostPort(localIP, localPort), 5*time.Second)
	if err != nil {
		logger.Debugf("tunnel: dialing local server failed: %v", err)
		return
	}
	defer func() { _ = local.Close() }()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(local, remote)
		if cw, ok := local.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(remote, local)
		_ = remote.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}
