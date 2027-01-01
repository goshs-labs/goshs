package sftpserver

import (
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/gliderlabs/ssh"
	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
	"goshs.de/goshs/v2/httpserver"
	"goshs.de/goshs/v2/logger"
	"goshs.de/goshs/v2/options"
	"goshs.de/goshs/v2/utils"
	"goshs.de/goshs/v2/webhook"
)

// SFTPServer represents an SFTP server configuration
type SFTPServer struct {
	IP          string
	Port        int
	KeyFile     string
	Username    string
	Password    string
	Root        string
	ReadOnly    bool
	UploadOnly  bool
	NoDelete    bool
	HideWebroot bool
	HostKeyFile string
	Webhook     webhook.Webhook
	Whitelist   *httpserver.Whitelist

	acl *httpserver.ProtocolACL // per-folder .goshs ACL enforcement (GHSA-2m7f-jq4x-rcj7)
	ln  net.Listener            // bound by Bind, served by Start
}

func NewSFTPServer(opts *options.Options, wl *httpserver.Whitelist, webhook webhook.Webhook) *SFTPServer {
	return &SFTPServer{
		IP:          opts.IP,
		Port:        opts.FTPPort,
		KeyFile:     opts.FTPKeyFile,
		Username:    opts.Username,
		Password:    opts.Password,
		Root:        opts.Webroot,
		ReadOnly:    opts.ReadOnly,
		UploadOnly:  opts.UploadOnly,
		NoDelete:    opts.NoDelete,
		HideWebroot: opts.HideWebroot,
		HostKeyFile: opts.FTPHostKeyFile,
		Webhook:     webhook,
		Whitelist:   wl,
		acl:         httpserver.NewProtocolACL(opts.Webroot),
	}
}

// protocolACL returns the .goshs ACL enforcer for this server, lazily building
// one from Root if the field was not set (e.g. an SFTPServer constructed as a
// struct literal in tests). Never caches on the lazy path, so it stays race-free
// under the per-connection serving goroutines; NewSFTPServer sets acl up front
// for the production path.
func (s *SFTPServer) protocolACL() *httpserver.ProtocolACL {
	if s.acl != nil {
		return s.acl
	}
	return httpserver.NewProtocolACL(s.Root)
}

// Bind acquires the listening socket so a port conflict is reported to the
// caller synchronously instead of a serving goroutine swallowing it.
func (s *SFTPServer) Bind() error {
	ln, err := net.Listen("tcp", net.JoinHostPort(s.IP, strconv.Itoa(s.Port)))
	if err != nil {
		return fmt.Errorf("SFTP: failed to listen on %s:%d: %w", s.IP, s.Port, err)
	}
	s.ln = ln
	return nil
}

// Start initializes and starts the SFTP server
// checkPassword verifies SFTP password credentials against -b. The configured
// password may be a bcrypt hash, which must be verified as a hash rather than
// compared as the literal password (GHSA-qjjr-pc25-pj69).
//
// An empty configured password never authenticates: SFTP auth is mandatory, so
// it must not degrade to "username only" (GHSA-hhv7-wp66-4vfv).
func (s *SFTPServer) checkPassword(user, password string) bool {
	if s.Password == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(user), []byte(s.Username)) == 1 && utils.CheckPassword(s.Password, password)
}

func (s *SFTPServer) Start() error {
	var err error

	// Define a simple password auth handler
	sshServer := ssh.Server{
		Addr: net.JoinHostPort(s.IP, strconv.Itoa(s.Port)),
		Handler: func(s ssh.Session) {
			// Deny default ssh connections
			_, err = io.WriteString(s, "This server only supports SFTP.\n")
			if err != nil {
				return
			}
			err = s.Exit(1)
			if err != nil {
				return
			}
		},
	}

	if s.HostKeyFile != "" {
		privateBytes, err := os.ReadFile(s.HostKeyFile)
		if err != nil {
			return err
		}

		private, err := gossh.ParsePrivateKey(privateBytes)
		if err != nil {
			return err
		}

		sshServer.HostSigners = []ssh.Signer{private}
	}

	if s.Username != "" || s.Password != "" {
		sshServer.PasswordHandler = func(ctx ssh.Context, password string) bool {
			return s.checkPassword(ctx.User(), password)
		}
	}

	// User authorized_keys if provided
	if s.KeyFile != "" {
		authorizedKeys, err := loadAuthorizedKeys(s.KeyFile)
		if err != nil {
			return err
		}
		sshServer.PublicKeyHandler = func(ctx ssh.Context, key ssh.PublicKey) bool {
			return authorizedKeys[string(key.Marshal())]
		}
	}

	// Add SFTP Handler
	sshServer.SubsystemHandlers = map[string]ssh.SubsystemHandler{
		"sftp": func(sess ssh.Session) {
			// Whitelist
			if isAllowedIP(sess.RemoteAddr(), s.Whitelist) {
				var server *sftp.RequestServer
				// Set handler read only or upload only or default
				if s.ReadOnly {
					roHandler := &ReadOnlyHandler{
						Root:       s.Root,
						ClientIP:   sess.RemoteAddr().String(),
						SFTPServer: s,
					}
					server = s.requestServer(sess, roHandler.GetHandler())
				} else if s.UploadOnly {
					uoHandler := &UploadOnlyHandler{
						Root:       s.Root,
						ClientIP:   sess.RemoteAddr().String(),
						SFTPServer: s,
					}
					server = s.requestServer(sess, uoHandler.GetHandler())
				} else {
					dh := &DefaultHandler{
						Root:       s.Root,
						ClientIP:   sess.RemoteAddr().String(),
						SFTPServer: s,
					}
					server = s.requestServer(sess, dh.GetHandler())
				}

				if err := server.Serve(); err == io.EOF {
					server.Close()
				} else if err != nil {
					logger.Errorf("SFTP server error: %+v", err)
				}
			} else {
				logger.Warnf("[WHITELIST] SFTP access denied for IP: %v", sess.RemoteAddr())
			}
		},
	}

	// Bind lazily if a caller did not already do so via Bind.
	if s.ln == nil {
		if err := s.Bind(); err != nil {
			return err
		}
	}

	logger.Infof("Starting SFTP server on port %s:%d", s.IP, s.Port)
	return sshServer.Serve(s.ln)
}

// requestServer serves h to one session. Clients see the real webroot as their
// start directory unless it is to be hidden.
func (s *SFTPServer) requestServer(rw io.ReadWriteCloser, h sftp.Handlers) *sftp.RequestServer {
	if s.HideWebroot {
		return sftp.NewRequestServer(rw, hidePathHandlers(s.Root, h))
	}
	return sftp.NewRequestServer(rw, h, sftp.WithStartDirectory(s.Root))
}

func (s *SFTPServer) HandleWebhookSend(event string, r *sftp.Request, ip string, blocked bool) {
	var message string
	if s.HideWebroot {
		r = r.WithContext(r.Context())
		r.Filepath = s.hideRoot(r.Filepath)
		r.Target = s.hideRoot(r.Target)
	}
	if blocked {
		switch r.Method {
		case "Rename":
			message = fmt.Sprintf("[SFTP] BLOCKED %s - [%s] - \"%s to %s\"", ip, r.Method, r.Filepath, r.Target)
		default:
			message = fmt.Sprintf("[SFTP] BLOCKED %s - [%s] - \"%s\"", ip, r.Method, r.Filepath)
		}
	} else {
		switch r.Method {
		case "Rename":
			message = fmt.Sprintf("[SFTP] %s - [%s] - \"%s to %s\"", ip, r.Method, r.Filepath, r.Target)
		default:
			message = fmt.Sprintf("[SFTP] %s - [%s] - \"%s\"", ip, r.Method, r.Filepath)
		}
	}

	logger.HandleWebhookSend(message, "ftp", s.Webhook)
}

// hideRoot strips the webroot from a path of a hidePathHandler request. On
// Windows that path has been through rewritePathWindows.
func (s *SFTPServer) hideRoot(p string) string {
	if s.Root == "/" {
		return p
	}
	return strings.TrimPrefix(strings.TrimPrefix(p, s.Root), rewritePathWindows(s.Root))
}
