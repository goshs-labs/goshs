package sanity

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"goshs.de/goshs/v2/ca"
	"goshs.de/goshs/v2/config"
	"goshs.de/goshs/v2/goshsversion"
	"goshs.de/goshs/v2/logger"
	"goshs.de/goshs/v2/options"
	"goshs.de/goshs/v2/update"
	"goshs.de/goshs/v2/utils"
)

func Sanitize(opts *options.Options) (*options.Options, error) {
	var err error
	wd, _ := os.Getwd()

	// Abspath for webroot
	// Trim trailing / for linux/mac and \ for windows, but never past the
	// filesystem root: "-d /" used to collapse to "" and silently serve the
	// working directory instead of "/".
	opts.Webroot = trimTrailingSeparators(opts.Webroot)
	if !filepath.IsAbs(opts.Webroot) {
		opts.Webroot, err = filepath.Abs(filepath.Join(wd, opts.Webroot))
		if err != nil {
			return opts, fmt.Errorf("Webroot cannot be constructed: %w", err)
		}
	} else {
		// Clean an absolute webroot too ("/srv//share" -> "/srv/share") so it
		// compares equal to the cleaned upload folder below.
		opts.Webroot = filepath.Clean(opts.Webroot)
	}

	// Abspath for the upload folder as well. Both options.Parse and
	// config.LoadConfig default it to the webroot before Sanitize runs, so a
	// relative value stayed relative while the webroot above became absolute.
	// sanitizePath(".", "/f") then yields "f", which is not prefixed by ".",
	// and every PUT was rejected with "path escapes root". Relative upload
	// folders resolve against the working directory, same as the webroot.
	if opts.UploadFolder != "" && !filepath.IsAbs(opts.UploadFolder) {
		opts.UploadFolder, err = filepath.Abs(filepath.Join(wd, opts.UploadFolder))
		if err != nil {
			return opts, fmt.Errorf("Upload folder cannot be constructed: %w", err)
		}
	} else if opts.UploadFolder != "" {
		// An absolute upload folder is cleaned as well. It is defaulted from the
		// webroot *before* the trailing-slash trim above, so "-d /srv/share/"
		// left it as "/srv/share/" while the webroot became "/srv/share", and the
		// TUI status line (UploadFolder != Webroot) showed a spurious upload dir.
		opts.UploadFolder = filepath.Clean(opts.UploadFolder)
	}

	return opts, nil
}

// trimTrailingSeparators strips trailing "/" and "\\" from p, stopping at a
// filesystem root ("/", `C:\`) so that root keeps its separator.
func trimTrailingSeparators(p string) string {
	minLen := len(filepath.VolumeName(p)) + 1
	for len(p) > minLen && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, "\\")) {
		p = p[:len(p)-1]
	}
	return p
}

// hasBasicAuthPassword reports whether a -b value ("user:pass", the user may be
// empty) sets a password. An empty -b, ":" or "user:" leave the web server
// without a usable credential, so they must not satisfy a guard that requires
// basic auth (-c, --catcher) — GHSA-q8c9-w8wx-m36c.
func hasBasicAuthPassword(basicAuth string) bool {
	_, pass, ok := strings.Cut(basicAuth, ":")
	return ok && pass != ""
}

func Check(opts *options.Options) (*options.Options, error) {
	if opts.ConfigFile != "" {
		if pathInside(opts.Webroot, opts.ConfigPath) {
			logger.Warn("You are hosting your config file in the webroot of goshs. This is not recommended.")
			// Check if the process user can write the config file
			file, err := os.OpenFile(opts.ConfigPath, os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				return opts, err
			}
			defer file.Close()
			return opts, fmt.Errorf("%s", "The config file is accessible via goshs and is writeable by the user running goshs. This is a security issue. Read the docs at https://goshs.de/en/usage/config/index.html")
		}

		if _, pass, _ := strings.Cut(opts.BasicAuth, ":"); !utils.IsBcryptHash(pass) {
			logger.Warn("The password in the config file is not hashed. This is not recommended. Use goshs -H to hash the password.")
		}
	}
	// Sanity check for invisible mode
	if opts.Invisible {
		opts.WebDav = false
		opts.MDNS = false
		opts.Silent = false
		opts.DNS = false
		opts.SMTP = false
		opts.LDAP = false
		opts.FTP = false
		opts.TFTP = false
		logger.Warn("Invisible mode activated, disabling FTP/SFTP, TFTP, WebDAV, silent mode, DNS, SMTP, LDAP and mDNS support")
	}

	// Sanity checks for running without the HTTP server (--no-http)
	if opts.NoHTTP {
		if opts.Tunnel {
			return opts, fmt.Errorf("--tunnel exposes the HTTP server and cannot be combined with --no-http")
		}
		if !opts.WebDav && !opts.FTP && !opts.TFTP && !opts.SMB && !opts.LDAP && !opts.DNS && !opts.SMTP && !opts.TUI {
			return opts, fmt.Errorf("--no-http leaves nothing to serve: enable at least one other server (e.g. -w, -ftp, -tftp, -smb, -ldap, -dns, -smtp) or --tui")
		}
		if opts.CLI || opts.Silent {
			logger.Warn("--no-http is set: the web-only options -c/--cli and -si/--silent have no effect")
		}
		if opts.LDAP && opts.LDAPJNDIEnabled && opts.LDAPJNDIBase == "" {
			logger.Warn("--ldap-jndi derives its codeBase from the HTTP server, which --no-http disables; set --ldap-jndi-base to an external URL")
		}
	}

	// Global authentication (-b / -ca) must cover every protocol that serves the
	// webroot (GHSA-826r-wj9m-pgcv). TFTP carries no credentials at all, so it
	// cannot honour either; -ca is TLS client-cert auth and only reaches the
	// HTTP/WebDAV listeners, so FTP and SMB need -b to authenticate anyone.
	if opts.TFTP && (opts.BasicAuth != "" || opts.CertAuth != "") {
		return opts, fmt.Errorf("-tftp cannot be combined with authentication (-b / -ca): TFTP has no way to authenticate clients and would serve the protected webroot anonymously")
	}
	if opts.CertAuth != "" && !hasBasicAuthPassword(opts.BasicAuth) {
		if opts.FTP && !opts.FTPSFTPMode {
			return opts, fmt.Errorf("-ca only authenticates HTTP/WebDAV clients: -ftp also needs -b 'user:pass', or it would serve the webroot to anyone")
		}
		if opts.SMB {
			return opts, fmt.Errorf("-ca only authenticates HTTP/WebDAV clients: -smb also needs -b 'user:pass', or it would serve the webroot to anyone")
		}
	}

	// Sanity check for upload only vs read only
	if opts.UploadOnly && opts.ReadOnly {
		logger.Fatal("You can only select either 'upload only' or 'read only', not both.")
	}

	// Sanity check if cli mode is combined with auth and tls
	if opts.CLI && (!opts.SSL || !hasBasicAuthPassword(opts.BasicAuth)) {
		if opts.CLI && (!opts.SSL || opts.CertAuth == "") {
			logger.Fatal("With cli mode you need to enable basic/cert auth and tls for security reasons.")
		}
	}

	// Sanity check if catcher mode is combined with auth and tls
	if opts.Catcher && (!opts.SSL || !hasBasicAuthPassword(opts.BasicAuth)) {
		if opts.Catcher && (!opts.SSL || opts.CertAuth == "") {
			logger.Fatal("With catcher mode you need to enable basic/cert auth and tls for security reasons.")
		}
	}

	// Sanity check if CA mode enabled you will also need TLS enabled in some way
	if opts.CertAuth != "" && !opts.SSL {
		logger.Fatal("To use certificate based authentication with a CA cert you will need tls in any mode (-ss, -sk/-sc, -p12, -sl)")
	}

	// Sanity check for self-destruct timer
	if opts.TTL < 0 {
		logger.Fatal("The self-destruct timer (--ttl) cannot be negative.")
	}

	// Payload templating needs a source for {{.LHOST}}: either a single bound IP
	// (-i) or an explicit --tpl-var LHOST=. Warn (not fatal) so templates that do
	// not reference LHOST still work.
	if opts.Template {
		hasLHOST := false
		for _, kv := range opts.TemplateVars {
			if strings.HasPrefix(kv, "LHOST=") {
				hasLHOST = true
				break
			}
		}
		if !hasLHOST && (opts.IP == "" || opts.IP == "0.0.0.0") {
			logger.Warn("--template is enabled but no LHOST source: bind a single IP with -i or pass --tpl-var LHOST=...; {{.LHOST}} templates will error until set.")
		}
	}

	// Sanity check either user:pass or keyfile when using sftp mode
	if opts.FTP && opts.FTPSFTPMode && (opts.BasicAuth == "" && opts.FTPKeyFile == "") {
		logger.Fatal("When using SFTP you need to either specify an authorized keyfile using -fkf or username and password using -b")
	}

	// Sanity check: empty username is not valid for SFTP password auth
	if opts.FTP && opts.FTPSFTPMode && strings.HasPrefix(opts.BasicAuth, ":") {
		logger.Fatal("When using SFTP with password authentication, the username cannot be empty. Please provide a non-empty username with -b 'user:pass'.")
	}

	// Sanity check: empty password is not valid for SFTP password auth either.
	// SFTP auth is mandatory, and an empty -b password (e.g. -b "$U:$UNSET")
	// would accept the username with no password (GHSA-hhv7-wp66-4vfv).
	if opts.FTP && opts.FTPSFTPMode && opts.BasicAuth != "" && strings.HasSuffix(opts.BasicAuth, ":") {
		logger.Fatal("When using SFTP with password authentication, the password cannot be empty. Please provide a non-empty password with -b 'user:pass', or use an authorized keyfile (-fkf).")
	}

	if yes, out := update.CheckForUpdates(goshsversion.GoshsVersion); yes {
		logger.Warnf("There is a newer Version (%s) of goshs available. Run --update to update goshs.", out)
	} else {
		if out != "" {
			logger.Warnf("Failed to check for updates: %+v", out)
		} else {
			logger.Infof("You are running the newest version (%s) of goshs", goshsversion.GoshsVersion)
		}
	}

	return opts, nil
}

func FurtherProcessing(opts *options.Options) (*options.Options, error) {
	// Parse repeatable --tpl-var KEY=VALUE entries (from CLI or config) into a map.
	// Runs here so both the CLI flags and config-file values are merged in first.
	opts.TemplateVarsParsed = make(map[string]string)
	for _, kv := range opts.TemplateVars {
		key, val, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			logger.Warnf("ignoring malformed --tpl-var %q (expected KEY=VALUE)", kv)
			continue
		}
		opts.TemplateVarsParsed[key] = val
	}

	// check for basic auth
	if opts.BasicAuth != "" {
		auth := strings.SplitN(opts.BasicAuth, ":", 2)
		if len(auth) < 2 {
			fmt.Println("Wrong basic auth format. Please provide user:password separated by a colon")
			os.Exit(-1)
		}
		opts.Username = auth[0]
		opts.Password = auth[1]
		// NTLM (SMB) is computed from the plaintext password. With the bcrypt
		// form of -b the hash string itself would become the SMB password
		// (GHSA-qjjr-pc25-pj69), so refuse the combination.
		if opts.SMB && utils.IsBcryptHash(opts.Password) {
			return opts, fmt.Errorf("-smb needs the plaintext password in -b: SMB (NTLM) cannot verify a bcrypt hash")
		}
	}

	// If Let's Encrypt is in play we need to fetch the key and cert, write them to disc and set their path in MyKey and MyCert
	// They go to the config dir, never the working directory (= default
	// webroot), see GHSA-wgcq-p53h-vqxm.
	if opts.LetsEncrypt {
		cfgDir, err := config.Dir()
		if err != nil {
			return opts, err
		}
		opts.MyKey, opts.MyCert = ca.GetLECertificateAndKey(opts.LEEmail, strings.Split(opts.LEDomains, ","), opts.LEHTTPPort, opts.LETLSPort, filepath.Join(cfgDir, "letsencrypt"))
	}

	if opts.Output != "" && !filepath.IsAbs(opts.Output) {
		// If the provided path is not an abspath then merge with CWD
		wd, _ := os.Getwd()
		opts.Output = filepath.Join(wd, opts.Output)
	}

	if err := checkSecretsOutsideWebroot(opts); err != nil {
		return opts, err
	}

	// If a logpath/-file is provided via -o/--output set the multiwriter to output both
	if opts.Output != "" {

		logFile, err := os.OpenFile(opts.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			logger.Panicf("Cannot open file to write output logfile: %s - %+v", opts.Output, err)
		}

		multiWriter := io.MultiWriter(os.Stdout, logFile)
		logger.LogFile(multiWriter)
	}

	return opts, nil
}

// servesWebroot reports whether any enabled server exposes the webroot.
func servesWebroot(opts *options.Options) bool {
	return !opts.NoHTTP || opts.WebDav || opts.FTP || opts.TFTP || opts.SMB
}

// pathInside reports whether p lies inside the directory root. p itself and any
// number of its parents may not exist yet. Existing ancestors are compared with
// os.SameFile rather than by spelling, so symlinks and alternate-case names on
// case-insensitive filesystems (macOS, Windows) cannot hide the containment.
func pathInside(root, p string) bool {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	// Resolve the deepest existing ancestor: a symlink's lexical parent is not
	// the parent of its target.
	for dir := abs; ; dir = filepath.Dir(dir) {
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			abs = r
			break
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		return false
	}
	for dir := abs; ; dir = filepath.Dir(dir) {
		if info, err := os.Stat(dir); err == nil && os.SameFile(rootInfo, info) {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

// checkSecretsOutsideWebroot refuses to start when goshs would serve its own
// TLS private key/certificate or its log file (which records captured hashes
// and credentials) from the webroot. Same reasoning as the config-file check
// in Check (GHSA-wgcq-p53h-vqxm, GHSA-87hr-p7g9-523r).
func checkSecretsOutsideWebroot(opts *options.Options) error {
	if !servesWebroot(opts) {
		return nil
	}
	for _, f := range []struct{ flag, path string }{
		{"-sk", opts.MyKey},
		{"-sc", opts.MyCert},
		{"-p12", opts.MyP12},
		{"-o", opts.Output},
		// SFTP host private key (GHSA-m7cv-3537-fq64).
		{"-fhk", opts.FTPHostKeyFile},
	} {
		if f.path != "" && pathInside(opts.Webroot, f.path) {
			return fmt.Errorf("%s %s lies inside the webroot %s and would be served to clients: move it outside the webroot", f.flag, f.path, opts.Webroot)
		}
	}
	return nil
}
