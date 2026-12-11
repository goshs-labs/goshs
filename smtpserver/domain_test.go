package smtpserver

import (
	"net/smtp"
	"testing"

	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/chat"
	"goshs.de/goshs/v2/options"
	"goshs.de/goshs/v2/webhook"
	"goshs.de/goshs/v2/ws"
)

// GHSA-p5mq-j48q-vhgg: -smtp-domain must reach the backend, so a running
// server refuses recipients outside the configured domain.
func TestStart_SMTPDomainRestrictsRecipients(t *testing.T) {
	hub := ws.NewHub(chat.New(), false)
	go hub.Run()
	wh := webhook.Register(false, "", "discord", []string{})
	srv := NewSMTP(&options.Options{IP: "127.0.0.1", SMTPPort: 0, SMTPDomain: "corp.local"}, hub, wh)
	require.NoError(t, srv.Bind())
	t.Cleanup(func() { _ = srv.ln.Close() })
	srv.Start()

	c, err := smtp.Dial(srv.ln.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.Mail("a@attacker.example"))
	require.Error(t, c.Rcpt("anyone@attacker.example"), "foreign recipient domain must be refused")
	require.NoError(t, c.Rcpt("victim@CORP.local"))
}
