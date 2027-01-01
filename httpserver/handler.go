package httpserver

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"goshs.de/goshs/v2/catcher"
	"goshs.de/goshs/v2/logger"
	"goshs.de/goshs/v2/smtpattach"
	"goshs.de/goshs/v2/utils"
	"goshs.de/goshs/v2/ws"
)

// embedded will give additional embedded content shipped with the binary
func (fs *FileServer) embedded(w http.ResponseWriter, req *http.Request) error {
	path := "embedded" + req.URL.Path
	// Load file from embed package

	embeddedFile, err := embedded.ReadFile(path)
	if err != nil {
		logger.Errorf("embedded file: %+v cannot be loaded: %+v", path, err)
		return err
	}

	// Get mimetype from extension
	contentType := utils.MimeByExtension(path)

	// Set mimetype and deliver to browser. http.ServeContent adds Range support;
	// the embedded bytes are seekable via bytes.Reader.
	w.Header().Set("Content-Type", contentType)
	http.ServeContent(w, req, filepath.Base(path), time.Time{}, bytes.NewReader(embeddedFile))

	return nil
}

// conPtyShellSource is the upstream location goshs downloads ConPtyShell.ps1
// from when no local copy is provided in the webroot.
const conPtyShellSource = "https://raw.githubusercontent.com/antonioCoco/ConPtyShell/master/Invoke-ConPtyShell.ps1"

var (
	conPtyMu    sync.Mutex
	conPtyCache []byte
)

// conPtyShell serves ConPtyShell.ps1 for the Windows shell-upgrade feature.
// It is no longer embedded in the binary: goshs first looks for a
// ConPtyShell.ps1 in the webroot so operators can pin their own copy, and if
// none is present downloads it from upstream once and caches it in memory for
// subsequent requests. The route is reachable without authentication (see the
// auth middleware) so a caught Windows host can fetch it.
func (fs *FileServer) conPtyShell(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")

	// Prefer a local copy in the webroot.
	local := filepath.Join(fs.Webroot, "ConPtyShell.ps1")
	if data, err := os.ReadFile(local); err == nil {
		logger.Infof("serving ConPtyShell.ps1 from webroot: %s", local)
		http.ServeContent(w, req, "ConPtyShell.ps1", time.Time{}, bytes.NewReader(data))
		body := fs.emitCollabEvent(req, http.StatusOK)
		logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, body)
		return
	}

	// Fall back to a cached download from upstream.
	data, err := fetchConPtyShell()
	if err != nil {
		logger.Errorf("could not obtain ConPtyShell.ps1: %+v", err)
		fs.handleError(w, req, fmt.Errorf("ConPtyShell.ps1 unavailable: %w", err), http.StatusBadGateway)
		return
	}
	http.ServeContent(w, req, "ConPtyShell.ps1", time.Time{}, bytes.NewReader(data))
	body := fs.emitCollabEvent(req, http.StatusOK)
	logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, body)
}

// fetchConPtyShell downloads ConPtyShell.ps1 from upstream on first use and
// caches the bytes in memory. A failed download is not cached, so the next
// request retries.
func fetchConPtyShell() ([]byte, error) {
	conPtyMu.Lock()
	defer conPtyMu.Unlock()
	if conPtyCache != nil {
		return conPtyCache, nil
	}
	logger.Infof("downloading ConPtyShell.ps1 from %s", conPtyShellSource)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(conPtyShellSource)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream returned %s", resp.Status)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	conPtyCache = data
	return conPtyCache, nil
}

// static will give static content for style and function
func (fs *FileServer) static(w http.ResponseWriter, req *http.Request) {
	// Construct static path to file
	path := "static" + req.URL.Path
	// Load file from embed package
	staticFile, err := static.ReadFile(path)
	if err != nil {
		logger.Errorf("static file: %+v cannot be loaded: %+v", path, err)
		http.NotFound(w, req)
		return
	}

	// Get mimetype from extension
	contentType := utils.MimeByExtension(path)

	// Set mimetype and deliver to browser. http.ServeContent adds Range support;
	// the embedded bytes are seekable via bytes.Reader.
	w.Header().Set("Content-Type", contentType)
	http.ServeContent(w, req, filepath.Base(path), time.Time{}, bytes.NewReader(staticFile))
}

func (fs *FileServer) doDir(file *os.File, w http.ResponseWriter, req *http.Request, upath string, json bool) {
	// Check if a "name/" block entry hides this directory. dirBlockListed uses
	// the parent's *effective* ACL (the same merged list the listing filters
	// with) and resolves 8.3 short-name aliases (GHSA-wh5w-m4vw-7mjm); checking
	// only the immediate parent's .goshs let an ancestor's entry be bypassed by
	// requesting the folder directly (GHSA-5v54-7vcp-2f4h).
	if fs.dirBlockListed(file.Name()) {
		fs.handleError(w, req, fmt.Errorf("open %s: no such file or directory", file.Name()), 404)
		return
	}

	// Check for effective .goshs ACL (walks up to webroot so parent configs apply recursively)
	config, err := fs.findEffectiveACL(file.Name())
	if err != nil {
		logger.Errorf("error reading file based access config: %+v", err)
	}
	fs.processDir(w, req, file, upath, json, config)
}

func (fs *FileServer) doFile(file *os.File, w http.ResponseWriter, req *http.Request) {
	// Walk up from the file's directory to find the effective .goshs ACL
	parent := filepath.Dir(file.Name())
	config, err := fs.findEffectiveACL(parent)
	if err != nil {
		logger.Errorf("error reading file based access config: %+v", err)
	}
	fs.sendFile(w, req, file, config)
}

// checkCSRF validates that mutating requests are not cross-origin browser
// submissions abusing cached credentials.
//
// We accept a request if any of the following holds:
//
//  1. It carries the correct X-CSRF-Token header. The token is set by our own
//     frontend on every fetch() call, and a custom header forces a CORS
//     preflight that a malicious cross-origin page cannot satisfy.
//
//  2. It carries no Origin and no Referer header. Browsers always attach at
//     least one of these on cross-origin requests, so their absence means the
//     request came from a non-browser client (curl, scripts, WebDAV clients).
//     Those clients do not silently replay cached basic-auth credentials, so
//     CSRF is not a meaningful threat for them. This preserves the ergonomics
//     of `curl -u user:pass -X DELETE /file` without an extra round-trip to
//     fetch the token.
//
//  3. The Origin (or Referer, as fallback) host matches our own Host header.
//     Same-origin browser requests are by definition not CSRF.
//
// Anything else — a browser request from a different origin without a valid
// token — is rejected.
func (fs *FileServer) checkCSRF(w http.ResponseWriter, req *http.Request) bool {
	if subtle.ConstantTimeCompare([]byte(req.Header.Get("X-CSRF-Token")), []byte(fs.CSRFToken)) == 1 {
		return true
	}

	origin := req.Header.Get("Origin")
	referer := req.Header.Get("Referer")
	if origin == "" && referer == "" {
		return true
	}

	source := origin
	if source == "" {
		source = referer
	}
	if u, err := url.Parse(source); err == nil && u.Host == req.Host {
		return true
	}

	http.Error(w, "Forbidden", http.StatusForbidden)
	return false
}

// catcherWebEnabled reports whether the reverse-shell catcher's web API and
// relay may be served. Only --catcher enables them (sanity.Check then demands
// TLS plus real auth); the TUI SHELLS pane shares the same manager, so without
// this gate anonymous web clients could hijack shells caught in the TUI and
// open arbitrary listeners on the host (GHSA-4rm2-5fhf-r98h). Invisible mode
// never exposes it.
func (fs *FileServer) catcherWebEnabled() bool {
	return fs.Options != nil && fs.Options.Catcher && !fs.Invisible
}

// denyCatcherDisabled rejects a catcher request when the web catcher is off,
// answering as if the route did not exist. Returns true if it responded.
func (fs *FileServer) denyCatcherDisabled(w http.ResponseWriter, req *http.Request) bool {
	if fs.catcherWebEnabled() {
		return false
	}
	if fs.Invisible {
		fs.handleInvisible(w)
	} else {
		fs.handleError(w, req, fmt.Errorf("%s", "catcher is disabled"), http.StatusNotFound)
	}
	return true
}

// hasGlobalAuth reports whether every web request must authenticate, via -b
// (the basic-auth middleware) or -ca (TLS client certificates).
func (fs *FileServer) hasGlobalAuth() bool {
	return fs.User != "" || fs.Pass != "" || fs.CACert != ""
}

// webrootACLSatisfied applies the webroot's effective .goshs ACL to req.
// Returns false if the request has already been rejected.
func (fs *FileServer) webrootACLSatisfied(w http.ResponseWriter, req *http.Request) bool {
	acl, err := fs.findEffectiveACL(fs.Webroot)
	if err != nil {
		logger.Errorf("error reading file based access config: %+v", err)
	}
	return fs.applyCustomAuth(w, req, acl)
}

func (fs *FileServer) earlyBreakParameters(w http.ResponseWriter, req *http.Request) bool {
	if _, ok := req.URL.Query()["smtp"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		// SMTP is disabled under --invisible, so there is never an attachment
		// to serve; answering with a 404 would only fingerprint the server.
		if fs.Invisible {
			fs.handleInvisible(w)
			return true
		}
		fs.handleSMTPAttachment(w, req)
		return true
	}
	if _, ok := req.URL.Query()["goshs-info"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		// The info blob reveals the webroot, key/cert paths and every port, so
		// it is gated by the webroot's .goshs like ?chatDown
		// (GHSA-w9p6-x355-rrcc). Invisible/silent never serve it anyway, so the
		// ACL is only consulted when the blob would be returned (no 401
		// fingerprint under --invisible).
		if !fs.Invisible && !fs.Silent && !fs.webrootACLSatisfied(w, req) {
			return true
		}
		fs.handleInfo(w)
		return true
	}
	if _, ok := req.URL.Query()["ws"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		// The live feed carries every URL other clients fetch (plus captured
		// hashes), which is exactly what --invisible and --silent withhold
		// (GHSA-pvvr-rgjr-rv9r, GHSA-8g3f-7c79-j6xg). Neither mode serves the
		// web UI, so only authenticated scripted clients (e.g. the documented
		// `-I -c` command use) may still open the socket.
		if !fs.hasGlobalAuth() {
			if fs.Invisible {
				fs.handleInvisible(w)
				return true
			}
			if fs.Silent {
				fs.handleError(w, req, fmt.Errorf("%s", "websocket deactivated in silent mode"), http.StatusNotFound)
				return true
			}
		}
		// The socket carries the collaborator feed and the chat (incl. clear
		// commands), so it is gated by the webroot's .goshs like ?chatDown and
		// ?goshs-info (GHSA-4xq5-84mq-qmcg). Checked after the mode gates so
		// --invisible never answers with a 401 fingerprint.
		if !fs.webrootACLSatisfied(w, req) {
			return true
		}
		fs.socket(w, req)
		return true
	}
	if _, ok := req.URL.Query()["catcher-ws"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		if fs.denyCatcherDisabled(w, req) {
			return true
		}
		catcher.ServeCatcherWS(fs.CatcherMgr, w, req)
		return true
	}
	if apiAction, ok := req.URL.Query()["catcher-api"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		if fs.denyCatcherDisabled(w, req) {
			return true
		}
		fs.handleCatcherAPI(w, req, apiAction[0])
		return true
	}
	if _, ok := req.URL.Query()["chatDown"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		if !fs.NoChat && !fs.Invisible {
			// The chat log lives in the webroot: honour its .goshs ACL.
			if !fs.webrootACLSatisfied(w, req) {
				return true
			}
			fs.chatDown(w, req)
			return true
		}
	}
	if _, ok := req.URL.Query()["search"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		// A recursive name search is a listing of the whole tree, which both
		// --invisible and --silent withhold (like ?json and ?bulk).
		if fs.Invisible {
			fs.handleInvisible(w)
			return true
		}
		if fs.Silent {
			fs.handleError(w, req, fmt.Errorf("%s", "search deactivated in silent mode"), http.StatusNotFound)
			return true
		}
		fs.search(w, req)
		return true
	}
	if _, ok := req.URL.Query()["bulk"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		// A bulk zip of a directory is a recursive listing plus contents,
		// which --silent withholds just like ?json (GHSA-8mj6-8x47-4hpj).
		if fs.Silent && !fs.Invisible {
			fs.handleError(w, req, fmt.Errorf("%s", "bulk download deactivated in silent mode"), http.StatusNotFound)
			return true
		}
		if !fs.Invisible {
			fs.bulkDownload(w, req)
		} else {
			fs.handleInvisible(w)
		}
		return true
	}
	if _, ok := req.URL.Query()["static"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		if !fs.Invisible {
			fs.static(w, req)
		} else {
			fs.handleInvisible(w)
		}
		return true
	}
	if _, ok := req.URL.Query()["embedded"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		if err := fs.embedded(w, req); err != nil {
			// handleError sends the 404 (the old code only logged it, so the
			// client got an empty 200) and hijacks the connection when invisible.
			fs.handleError(w, req, err, http.StatusNotFound)
			return true
		}
		body := fs.emitCollabEvent(req, http.StatusOK)
		logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, body)
		return true
	}
	if _, ok := req.URL.Query()["conpty"]; ok {
		fs.conPtyShell(w, req)
		return true
	}
	if _, ok := req.URL.Query()["share"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		if !fs.checkCSRF(w, req) {
			return true
		}
		if !fs.Invisible {
			fs.CreateShareHandler(w, req)
		} else {
			fs.handleInvisible(w)
		}
		return true
	}
	if _, ok := req.URL.Query()["redirect"]; ok {
		if denyForTokenAccess(w, req) {
			return true
		}
		if !fs.Invisible {
			fs.handleRedirect(w, req)
		} else {
			fs.handleInvisible(w)
		}
		return true
	}
	if _, ok := req.URL.Query()["token"]; ok {
		if !fs.Invisible {
			switch req.Method {
			case http.MethodGet:
				fs.ShareHandler(w, req)
			case http.MethodDelete:
				if !fs.checkCSRF(w, req) {
					return true
				}
				fs.DeleteShareHandler(w, req)
			default:
			}
		} else {
			fs.handleInvisible(w)
		}
		return true
	}
	return false
}

// handler is the function which actually handles dir or file retrieval
func (fs *FileServer) handler(w http.ResponseWriter, req *http.Request) {
	// Early break for /?ws, /?chatDown, /?bulk, /?static, ?embedded, ?share, ?token
	if ok := fs.earlyBreakParameters(w, req); ok {
		return
	}

	// Define if to return json instead of html parsing
	json := false
	if _, ok := req.URL.Query()["json"]; ok {
		json = true
	}

	// Ignore default browser call to /favicon.ico
	if req.URL.Path == "/favicon.ico" {
		return
	}

	open, err := sanitizePath(fs.Webroot, req.URL.Path)
	if err != nil {
		fs.handleError(w, req, err, http.StatusBadRequest)
		return
	}
	// Relative path used by templates
	upath := fs.webrootRelPath(open)

	// Check if you are in a dir
	// disable G304 (CWE-22): Potential file inclusion via variable
	// #nosec G304
	file, err := os.Open(open)
	if os.IsNotExist(err) {
		fs.handleError(w, req, err, http.StatusNotFound)
		return
	}
	if os.IsPermission(err) {
		fs.handleError(w, req, err, http.StatusInternalServerError)
		return
	}
	if err != nil {
		// Handle general error
		logger.Info(err)
		return
	}
	// disable G307 (CWE-703): Deferring unsafe method "Close" on type "*os.File"
	// #nosec G307
	defer file.Close()

	// Switch and check if dir
	stat, _ := file.Stat()

	// Skip collaborator logging for paths protected by a .goshs ACL to avoid
	// broadcasting credentials (Authorization header) to the public collab feed.
	targetDir := open
	if !stat.IsDir() {
		targetDir = filepath.Dir(open)
	}
	acl, _ := fs.findEffectiveACL(targetDir)
	if acl.Auth == "" {
		body := fs.emitCollabEvent(req, http.StatusOK)
		logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, body)
	}

	if stat.IsDir() {
		fs.doDir(file, w, req, upath, json)
	} else {
		fs.doFile(file, w, req)
	}
}

// Applies custom auth for file based acls
func (fileS *FileServer) applyCustomAuth(w http.ResponseWriter, req *http.Request, acl configFile) bool {
	if acl.Auth != "" {
		if !fileS.Invisible {
			w.Header().Set("WWW-Authenticate", `Basic realm="Filebased Restricted"`)
		}

		username, password, authOK := req.BasicAuth()
		if !authOK {
			fileS.handleError(w, req, fmt.Errorf("%s", "not authorized"), http.StatusUnauthorized)
			return false
		}

		user, passwordHash, ok := strings.Cut(acl.Auth, ":")
		if !ok {
			fileS.handleError(w, req, fmt.Errorf("%s", "invalid auth format in config file"), http.StatusInternalServerError)
			return false
		}

		if username != user || !checkPasswordHash(password, passwordHash) {
			fileS.handleError(w, req, fmt.Errorf("%s", "not authorized"), http.StatusUnauthorized)
			return false
		}
	}
	return true
}

// aclSatisfied reports whether req satisfies the ACL's auth requirement. Unlike
// applyCustomAuth it writes nothing to the response, so it is safe to call mid-
// response (e.g. while streaming a zip archive in bulkDownload).
func aclSatisfied(req *http.Request, acl configFile) bool {
	if acl.Auth == "" {
		return true
	}
	username, password, authOK := req.BasicAuth()
	if !authOK {
		return false
	}
	user, passwordHash, ok := strings.Cut(acl.Auth, ":")
	if !ok {
		return false
	}
	return username == user && checkPasswordHash(password, passwordHash)
}

func (fileS *FileServer) constructEmbedded() []item {
	var err error
	// Construct Items for embedded files
	embeddedItems := make([]item, 0)
	// Iterate over FileInfo of embedded FS
	err = fs.WalkDir(embedded, ".",
		func(pathS string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			// Set item fields
			item := item{}
			if !d.IsDir() {
				name_temp := url.PathEscape(pathS)
				name_temp = strings.TrimPrefix(name_temp, "embedded")
				item.Name = strings.ReplaceAll(name_temp, "%2F", "/")
				item.Ext = strings.ToLower(utils.ReturnExt(d.Name()))
				uri_temp := url.PathEscape(pathS)
				uri_temp = strings.TrimPrefix(uri_temp, "embedded")
				uri_temp = strings.TrimPrefix(uri_temp, "%2F")
				item.URI = fmt.Sprintf("%s?embedded", uri_temp)

				// Add to items slice
				embeddedItems = append(embeddedItems, item)
			}

			return nil
		})
	if err != nil {
		logger.Errorf("error compiling list for embedded files: %+v", err)
	}

	return embeddedItems
}

func returnJsonDirListing(w http.ResponseWriter, items []item) {
	w.Header().Add("Content-Type", "application/json")
	resJson, err := json.Marshal(items)
	if err != nil {
		logger.Errorf("error marshaling items to json: %+v", err)
	}
	_, err = w.Write(resJson)
	if err != nil {
		logger.Errorf("error writing json as response: %+v", err)
	}
}

func (fileS *FileServer) constructSilent(w http.ResponseWriter) {
	tem := &baseTemplate{
		GoshsVersion: fileS.Version,
	}

	files := []string{"static/templates/silent.html"}

	t, err := template.ParseFS(static, files...)
	if err != nil {
		logger.Errorf("Error parsing templates: %+v", err)
	}

	if err := t.Execute(w, tem); err != nil {
		logger.Errorf("Error executing template: %+v", err)
	}
}

func (fileS *FileServer) constructDefault(w http.ResponseWriter, relpath string, items []item, embeddedItems []item) {
	var subdirectory bool
	// Windows upload compatibility
	if relpath == "\\" {
		relpath = "/"
	}

	if relpath != "/" {
		subdirectory = true
	} else {
		subdirectory = false
	}

	var breadcrumbParts []BreadcrumbPart
	for i, e := range strings.Split(relpath, "/") {
		if e != "" {
			breadcrumbParts = append(breadcrumbParts, BreadcrumbPart{Name: e, Path: strings.Join(strings.Split(relpath, "/")[:i+1], "/")})
		}
	}

	var fileItems []FileItem
	for _, item := range items {
		qrcode := GenerateQRCode(relpath + item.Name)
		fileItems = append(fileItems, FileItem{
			RelPath:    relpath,
			Name:       item.Name,
			IsDir:      item.IsDir,
			Size:       item.DisplaySize,
			SizeRaw:    item.SortSize,
			LastMod:    item.DisplayLastModified,
			LastModRaw: item.SortLastModified,
			Extension:  item.Ext,
			QRCode:     qrcode,
			Auth:       fileS.Pass != "" || fileS.CACert != "",
		})
	}

	var embeddedFiles []FileItem
	for _, item := range embeddedItems {
		qrcode := GenerateQRCode(relpath + item.Name)
		embeddedFiles = append(embeddedFiles, FileItem{
			RelPath:    relpath,
			Name:       item.Name,
			IsDir:      item.IsDir,
			Size:       item.DisplaySize,
			SizeRaw:    item.SortSize,
			LastMod:    item.DisplayLastModified,
			LastModRaw: item.SortLastModified,
			Extension:  item.Ext,
			QRCode:     qrcode,
			Auth:       fileS.Pass != "" || fileS.CACert != "",
		})
	}

	var chatMessages []ChatMessage
	messages, _ := fileS.Chat.GetEntries()
	for _, m := range messages {
		reactionsJSON := ""
		if len(m.Reactions) > 0 {
			if b, err := json.Marshal(m.Reactions); err == nil {
				reactionsJSON = string(b)
			}
		}
		chatMessages = append(chatMessages, ChatMessage{
			ID:            m.ID,
			Author:        m.Author,
			Content:       m.Content,
			Time:          m.Time,
			Edited:        m.Edited,
			ReactionsJSON: reactionsJSON,
		})
	}

	// http(s)://ip:port port only if not 80 and 443
	proto := "http"
	if fileS.SSL {
		proto = "https"
	}
	port := fileS.Port
	if fileS.Port == 80 || fileS.Port == 443 {
		port = 0
	}
	// prefer ip from public interface if available, otherwise use 127.0.0.1
	ip := fileS.IP
	if ip == "0.0.0.0" {
		ip = "127.0.0.1"
	}

	qrcodeRoot := GenerateQRCode(fmt.Sprintf("%s://%s:%d", proto, ip, port))
	shownRoot := fileS.Webroot
	if fileS.HideWebroot {
		shownRoot = "webroot"
	}
	uiData := UIData{
		GoshsVersion:      fileS.Version,
		AbsPath:           shownRoot,
		QRCode:            qrcodeRoot,
		BreadcrumbParts:   breadcrumbParts,
		Subdirectory:      subdirectory,
		ReadOnly:          fileS.ReadOnly,
		UploadOnly:        fileS.UploadOnly,
		NoChat:            fileS.NoChat,
		ChatUpload:        !fileS.NoChat && !fileS.ReadOnly,
		PersistChatImages: fileS.PersistChatImages && !fileS.ReadOnly,
		NoDelete:          fileS.NoDelete,
		Auth:              fileS.Pass != "" || fileS.CACert != "",
		CLI:               fileS.CLI,
		Embedded:          fileS.Embedded,
		Catcher:           fileS.Options != nil && fileS.Options.Catcher,
		Items:             fileItems,
		EmbeddedItems:     embeddedFiles,
		Chat:              chatMessages,
		SharedLinks:       fileS.snapshotSharedLinks(),
		CSRFToken:         fileS.CSRFToken,
		MaxUpload:         fileS.MaxUpload,
	}
	if !fileS.TTLDeadline.IsZero() {
		uiData.TTLDeadlineUnixMs = fileS.TTLDeadline.UnixMilli()
	}

	err := renderIndex(w, uiData)
	if err != nil {
		logger.Error(err)
	}
}

func (fileS *FileServer) constructItems(fis []fs.FileInfo, relpath string, acl configFile, r *http.Request) []item {
	var err error
	// Create empty slice
	items := make([]item, 0, len(fis))
	// Iterate over FileInfo of dir
	for _, fi := range fis {
		if isACLFileName(fi.Name()) {
			logger.Debug(".goshs detected and therefore applying")
			// Do not add it to items
			continue
		}
		// Hide the chat's on-disk sink (uploads + persisted log) from the
		// listing; the files remain directly reachable by their link.
		if fi.Name() == chatDirName {
			continue
		}
		// Filter block-listed entries through the shared helper, like every
		// other listing filter (webdavEnforceACL, ProtocolACL.visible, the
		// ?search walk). Comparing the configured entry against the display
		// name instead left a folder blocked by its bare name visible here
		// while every other protocol hid it, and skipped the alias
		// normalization of GHSA-wh5w-m4vw-7mjm.
		if blockListedEntry(acl.Block, fi.Name(), fi.IsDir()) {
			continue
		}
		item := item{}
		// Need to set this up here for directories to work
		item.Name = fi.Name()
		item.Ext = strings.ToLower(utils.ReturnExt(fi.Name()))
		// Add / to name if dir
		if fi.IsDir() {
			item.Name += "/"
			item.IsDir = true
			item.Ext = ""
		}
		// Set item fields
		item.URI = url.PathEscape(filepath.Join(relpath, fi.Name()))
		// Set QR Code link
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		url := fmt.Sprintf("%s://%s/%s", scheme, r.Host, strings.TrimPrefix(item.URI, "%2F"))
		item.QRCode = template.URL(GenerateQRCode(url))
		if fileS.Pass != "" || fileS.CACert != "" {
			item.AuthEnabled = true
		} else {
			item.AuthEnabled = false
		}
		item.DisplaySize = utils.ByteCountDecimal(fi.Size())
		item.SortSize = fi.Size()
		item.DisplayLastModified = fi.ModTime().Format("Mon Jan _2 15:04:05 2006")
		item.SortLastModified = fi.ModTime().UTC().UnixMilli()
		item.ReadOnly = fileS.ReadOnly
		item.NoDelete = fileS.NoDelete
		// Check and resolve symlink
		if fi.Mode()&os.ModeSymlink != 0 {
			item.IsSymlink = true
			item.SymlinkTarget, err = os.Readlink(filepath.Join(fileS.Webroot, relpath, fi.Name()))
			if err != nil {
				logger.Errorf("resolving symlink: %+v", err)
			}
			if fileS.HideWebroot {
				item.SymlinkTarget = ""
			}
		}
		// Add to items slice
		items = append(items, item)
	}

	// Sort slice all lowercase
	sort.Slice(items, func(i, j int) bool {
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})

	return items

}

func (fileS *FileServer) processDir(w http.ResponseWriter, req *http.Request, file *os.File, relpath string, jsonOutput bool, acl configFile) {
	// Early break for invisible mode
	if fileS.Invisible {
		fileS.handleInvisible(w)
		return
	}
	// Read directory FileInfo
	fis, err := file.Readdir(-1)
	if err != nil {
		fileS.handleError(w, req, err, http.StatusNotFound)
		return
	}

	// Cleanup for Windows Paths
	relpath = strings.TrimLeft(relpath, "\\")

	// Apply Custom Auth if there is any due to file based acl
	if ok := fileS.applyCustomAuth(w, req, acl); !ok {
		return
	}

	// Construct items list
	items := fileS.constructItems(fis, relpath, acl, req)

	// Handle embedded files
	embeddedItems := fileS.constructEmbedded()

	// if ?json output json listing
	if jsonOutput {
		if fileS.Silent {
			fileS.handleError(w, req, fmt.Errorf("%s", "json output deactivated in silent mode"), http.StatusNotFound)
			return
		}
		returnJsonDirListing(w, items)
		return
	}

	if fileS.Silent {
		fileS.constructSilent(w)
	} else {
		fileS.constructDefault(w, relpath, items, embeddedItems)
	}
}

func (fs *FileServer) sendFile(w http.ResponseWriter, req *http.Request, file *os.File, acl configFile) {
	if fs.UploadOnly {
		fs.handleError(w, req, fmt.Errorf("%s", "Download not allowed due to 'upload only' option"), http.StatusForbidden)
		return
	}

	// Apply Custom Auth if there
	if acl.Auth != "" {
		if !fs.Invisible {
			w.Header().Set("WWW-Authenticate", `Basic realm="Filebased Restricted"`)
		}

		username, password, authOK := req.BasicAuth()
		if !authOK {
			fs.handleError(w, req, fmt.Errorf("%s", "not authorized"), http.StatusUnauthorized)
			return
		}

		user, passwordHash, ok := strings.Cut(acl.Auth, ":")
		if !ok {
			fs.handleError(w, req, fmt.Errorf("%s", "invalid auth format in config file"), http.StatusInternalServerError)
			return
		}

		if username != user || !checkPasswordHash(password, passwordHash) {
			fs.handleError(w, req, fmt.Errorf("%s", "not authorized"), http.StatusUnauthorized)
			return
		}
	}

	stat, err := file.Stat()
	if err != nil {
		fs.handleError(w, req, err, http.StatusInternalServerError)
		return
	}

	// Enforce the .goshs and block-list guards against the actually opened file,
	// not the raw request path. A trailing slash (e.g. /dir/.goshs/) leaves
	// req.URL.Path with an empty final segment, while sanitizePath's
	// filepath.Clean strips it and opens the real file — so basing the checks on
	// req.URL.Path defeats both guards. file.Name() is the opened path, and
	// isACLFilePath / blockListedPath additionally resolve a Windows trailing-dot
	// or 8.3 short-name alias to its canonical on-disk name, so an aliased
	// spelling cannot leak the credential hashes or slip a hidden file past the
	// block list (GHSA-wh5w-m4vw-7mjm; stat.Name() reflects the alias and would
	// miss).

	// Never serve the .goshs file, returning the same error as if it were not
	// there so it is also not possible to enumerate.
	if isACLFilePath(file.Name()) {
		fs.handleError(w, req, fmt.Errorf("open %s: no such file or directory", file.Name()), 404)
		return
	}

	// Check if file is in block list and discard.
	if blockListedPath(acl.Block, file.Name()) {
		fs.handleError(w, req, fmt.Errorf("open %s: no such file or directory", file.Name()), 404)
		return
	}

	// Set the content type and (for downloads) the disposition before serving.
	// http.ServeContent honours a pre-set Content-Type, so this preserves the
	// previous behaviour while it transparently adds HTTP Range support.
	_, isDownload := req.URL.Query()["download"]
	if isDownload {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf("attachment; filename=\"%s\"; modification-date=\"%s\"", stat.Name(), stat.ModTime().Format(time.RFC1123Z)))
	} else {
		w.Header().Set("Content-Type", utils.MimeByExtension(stat.Name()))
	}
	// Webroot files are untrusted content: sandbox CSP so an uploaded
	// .html/.svg cannot script the goshs origin (GHSA-7768-5mfg-ph68).
	applyUntrustedContentHeaders(w.Header())

	// Payload templating: when enabled and explicitly requested with ?tpl, render
	// the file through text/template and serve the result instead of the raw
	// bytes. Rendered output is served with a zero modtime so it is never cached
	// as if it were a static file.
	var content io.ReadSeeker = file
	modtime := stat.ModTime()
	if fs.templatingEnabled() && req.URL.Query().Has("tpl") {
		raw, err := io.ReadAll(file)
		if err != nil {
			fs.handleError(w, req, err, http.StatusInternalServerError)
			return
		}
		rendered, err := fs.renderTemplate(raw)
		if err != nil {
			fs.handleError(w, req, fmt.Errorf("template render failed: %w (if this is about LHOST, bind a single IP with -i or pass --tpl-var LHOST=...)", err), http.StatusInternalServerError)
			return
		}
		content = bytes.NewReader(rendered)
		modtime = time.Time{}
	}

	// http.ServeContent handles Range / If-Range / If-Modified-Since requests
	// (206 Partial Content, 304 Not Modified), HEAD, Content-Length,
	// Last-Modified and Accept-Ranges — enabling resumable and seekable
	// downloads. The *os.File (or rendered bytes.Reader) is the io.ReadSeeker.
	http.ServeContent(w, req, stat.Name(), modtime, content)

	// Send webhook message
	event, verb := "view", "viewed"
	if isDownload {
		event, verb = "download", "downloaded"
	}
	logger.HandleWebhookSend(fmt.Sprintf("[WEB] File %s: %s", verb, fs.displayPath(filepath.Join(fs.Webroot, req.URL.Path))), event, fs.Webhook)
}

// socket will handle the socket connection
func (fs *FileServer) socket(w http.ResponseWriter, req *http.Request) {
	ok := ws.ServeWS(fs.Hub, w, req)
	if !ok {
		fs.handleError(w, req, fmt.Errorf("failed to serve websocket"), http.StatusInternalServerError)
		return
	}
}

// deleteFile will delete a file
func (fs *FileServer) deleteFile(w http.ResponseWriter, req *http.Request) {
	deletePath, err := sanitizePath(fs.Webroot, req.URL.Path)
	if err != nil {
		http.Error(w, "Cannot delete file", http.StatusBadRequest)
		body := fs.emitCollabEvent(req, http.StatusBadRequest)
		logger.LogRequest(req, http.StatusBadRequest, fs.Verbose, fs.Webhook, body)
		return
	}

	// Block deletion of the .goshs ACL file itself, under any alias spelling
	// (GHSA-8v6q-gvgc-m3vq).
	if isACLFilePath(deletePath) {
		fs.handleError(w, req, fmt.Errorf("cannot delete ACL file"), http.StatusForbidden)
		return
	}

	// Enforce .goshs ACL (recursive: walks up to webroot). A directory is
	// governed by its own .goshs, a file by its parent's.
	aclDir := deletePath
	if info, statErr := os.Lstat(deletePath); statErr != nil || !info.IsDir() {
		aclDir = filepath.Dir(deletePath)
	}
	acl, aclErr := fs.findEffectiveACL(aclDir)
	if aclErr != nil {
		logger.Errorf("error reading file based access config: %+v", aclErr)
	}
	if ok := fs.applyCustomAuth(w, req, acl); !ok {
		return
	}

	// Enforce the .goshs block list: a block-listed file is treated as
	// non-existent everywhere else (read, share, bulk, WebDAV), so deleting it
	// must be refused too. Mirrors the read path's 404 response.
	if blockListedPath(acl.Block, deletePath) {
		fs.handleError(w, req, fmt.Errorf("open %s: no such file or directory", deletePath), http.StatusNotFound)
		return
	}

	// RemoveAll deletes downwards, but the ACL above was resolved upwards, so a
	// .goshs (auth or block list) deeper in the subtree was never consulted
	// (GHSA-rf62-vgq5-ggq5). Refuse unless the whole subtree is accessible.
	if !fs.subtreeRemovable(deletePath, func(a configFile) bool { return aclSatisfied(req, a) }) {
		fs.handleError(w, req, fmt.Errorf("cannot delete %s: subtree contains protected content", deletePath), http.StatusForbidden)
		return
	}

	err = os.RemoveAll(deletePath)
	if err != nil {
		logger.Warnf("error removing %+v", deletePath)
	}

	// Send webhook message
	logger.HandleWebhookSend(fmt.Sprintf("[WEB] File deleted: %s", fs.displayPath(deletePath)), "delete", fs.Webhook)

	body := fs.emitCollabEvent(req, http.StatusResetContent)
	logger.LogRequest(req, http.StatusResetContent, fs.Verbose, fs.Webhook, body)
}

// handleRedirect issues an HTTP redirect to the URL given in the ?url= query
// parameter. An optional ?status= selects the response code (must be 3xx,
// defaults to 302). Zero or more ?header= values in "Name: Value" format are
// written to the response before the redirect is sent.
func (fs *FileServer) handleRedirect(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()

	target := q.Get("url")
	if target == "" {
		fs.handleError(w, req, fmt.Errorf("redirect: missing required 'url' parameter"), http.StatusBadRequest)
		return
	}

	// Parse and validate status code
	status := http.StatusFound // 302 default
	if s := q.Get("status"); s != "" {
		code, err := strconv.Atoi(s)
		if err != nil || code < 300 || code > 399 {
			fs.handleError(w, req, fmt.Errorf("redirect: 'status' must be a 3xx code, got %q", s), http.StatusBadRequest)
			return
		}
		status = code
	}

	// Set any caller-supplied headers ("Name: Value")
	for _, h := range q["header"] {
		parts := strings.SplitN(h, ": ", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
			fs.handleError(w, req, fmt.Errorf("redirect: malformed header %q — expected 'Name: Value'", h), http.StatusBadRequest)
			return
		}
		w.Header().Set(strings.TrimSpace(parts[0]), parts[1])
	}

	http.Redirect(w, req, target, status)

	logger.HandleWebhookSend(fmt.Sprintf("[WEB] Redirect followed: %s → %s", req.RemoteAddr, target), "redirect", fs.Webhook)
	body := fs.emitCollabEvent(req, status)
	logger.LogRequest(req, status, fs.Verbose, fs.Webhook, body)
}

func (fs *FileServer) CreateShareHandler(w http.ResponseWriter, r *http.Request) {
	var downloadEntries []DownloadEntry
	var shareURLs []string
	var err error
	var stat os.FileInfo

	// If Auth is not used there is no sharing
	if fs.Pass == "" && fs.CACert == "" {
		body := fs.emitCollabEvent(r, 403)
		logger.LogRequest(r, 403, fs.Verbose, fs.Webhook, body)
		http.Error(w, "Sharing disabled when auth is disabled", http.StatusForbidden)
		return
	}

	fpath, err := sanitizePath(fs.Webroot, r.URL.Path)
	if err != nil {
		body := fs.emitCollabEvent(r, http.StatusBadRequest)
		logger.LogRequest(r, http.StatusBadRequest, fs.Verbose, fs.Webhook, body)
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}
	upath := fs.webrootRelPath(fpath)

	var expires time.Time
	var downloadLimit int

	now := time.Now()
	// Set expiration
	if _, ok := r.URL.Query()["expires"]; !ok {
		// Apply default of 60 minutes expiration
		expires = now.Add(time.Duration(3600 * time.Second))
	} else {
		seconds, err := strconv.Atoi(r.URL.Query()["expires"][0])
		if err != nil {
			body := fs.emitCollabEvent(r, 400)
			logger.LogRequest(r, 400, fs.Verbose, fs.Webhook, body)
			http.Error(w, "expires needs to be integer in seconds", http.StatusBadRequest)
			return
		}
		expires = now.Add(time.Duration(seconds) * time.Second)
	}

	// Set download limit
	if _, ok := r.URL.Query()["limit"]; !ok {
		// Appy default of 1 single download
		downloadLimit = 1
	} else {
		limit, err := strconv.Atoi(r.URL.Query()["limit"][0])
		if err != nil {
			body := fs.emitCollabEvent(r, 400)
			logger.LogRequest(r, 400, fs.Verbose, fs.Webhook, body)
			http.Error(w, "limit needs to be integer", http.StatusBadRequest)
			return
		}
		downloadLimit = limit
	}

	// Get stat for file
	stat, err = os.Stat(fpath)
	if err != nil {
		logger.Errorf("cannot get stat information for file: %s", fpath)
		http.Error(w, "cannot get stat information for file", 400)
		return
	}

	// Enforce the effective .goshs ACL before minting a token. A share token is a
	// capability handed to an unauthenticated third party, so it must only be
	// issued for a path the caller is actually allowed to read. Without this a
	// token minted with the global credential would bypass the per-directory
	// block list and per-directory basic auth (GHSA-mqvv-v9g7-4h3j). Mirrors the
	// bulkDownload ACL gate in updown.go.
	governing := fpath
	if !stat.IsDir() {
		governing = filepath.Dir(fpath)
	}
	// An unreadable ACL fails closed (denyAllAuth) and must still be applied
	// (GHSA-3q39-wmcx-q397).
	acl, aclErr := fs.findEffectiveACL(governing)
	if aclErr != nil {
		logger.Errorf("error reading file based access config: %+v", aclErr)
	}
	if ok := fs.applyCustomAuth(w, r, acl); !ok {
		return
	}
	if blockListedPath(acl.Block, fpath) || fs.dirBlockListed(fpath) {
		fs.handleError(w, r, fmt.Errorf("requested file is blocked"), http.StatusNotFound)
		return
	}

	// Fetch token
	token := GenerateToken()

	interfaceAdresses := make(map[string]string)
	// Return share URL
	if fs.IP == "0.0.0.0" {
		interfaceAdresses, err = utils.GetAllIPAddresses()
		if err != nil {
			logger.Errorf("There has been an error fetching the interface addresses: %+v\n", err)
		}
	} else {
		interfaceAdresses["0"] = "0.0.0.0"
	}

	protocol := "http://"
	if fs.SSL {
		protocol = "https://"
	}

	for _, ip := range interfaceAdresses {
		if fs.Port != 80 && fs.Port != 443 {
			url := fmt.Sprintf("%s%s:%d%s?token=%s", protocol, ip, fs.Port, upath, token)
			shareURLs = append(shareURLs, url)
			downloadEntry := DownloadEntry{
				DownloadURL: url,
				QRCode:      template.URL(GenerateQRCode(url)),
			}
			downloadEntries = append(downloadEntries, downloadEntry)
		} else {
			url := fmt.Sprintf("%s%s%s?token=%s", protocol, ip, upath, token)
			shareURLs = append(shareURLs, url)
			downloadEntry := DownloadEntry{
				DownloadURL: url,
				QRCode:      template.URL(GenerateQRCode(url)),
			}
			downloadEntries = append(downloadEntries, downloadEntry)
		}
	}

	sl := SharedLink{
		FilePath:        upath,
		DownloadEntries: downloadEntries,
		IsDir:           stat.IsDir(),
		Expires:         expires,
		Downloaded:      0,
		DownloadLimit:   downloadLimit,
	}

	// Add to map
	fs.sharedLinksMu.Lock()
	fs.SharedLinks[token] = sl
	fs.sharedLinksMu.Unlock()

	body := fs.emitCollabEvent(r, http.StatusOK)
	logger.LogRequest(r, http.StatusOK, fs.Verbose, fs.Webhook, body)
	logger.Debugf("A file was shared: %s", shareURLs[0])

	response := map[string][]string{
		"urls": shareURLs,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	err = json.NewEncoder(w).Encode(response)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

}

func (fs *FileServer) ShareHandler(w http.ResponseWriter, r *http.Request) {
	if _, hasToken := r.URL.Query()["token"]; !hasToken {
		http.Error(w, "error in token handler", http.StatusBadRequest)
		return
	}

	token := r.URL.Query().Get("token")

	// Consume the download slot atomically before serving to prevent TOCTOU races
	fs.sharedLinksMu.Lock()
	entry, ok := fs.SharedLinks[token]
	if !ok || time.Now().After(entry.Expires) ||
		(entry.DownloadLimit != -1 && entry.Downloaded >= entry.DownloadLimit) {
		fs.sharedLinksMu.Unlock()
		http.NotFound(w, r)
		return
	}
	entry.Downloaded++
	if entry.DownloadLimit != -1 && entry.Downloaded >= entry.DownloadLimit {
		delete(fs.SharedLinks, token)
	} else {
		fs.SharedLinks[token] = entry
	}
	fs.sharedLinksMu.Unlock()

	if entry.IsDir {
		q := r.URL.Query()
		q.Set("file", entry.FilePath)
		q.Set("bulk", "true")
		r.URL.RawQuery = q.Encode()
		fs.bulkDownload(w, r)
	} else {
		abs := filepath.Join(fs.Webroot, entry.FilePath)
		file, err := os.Open(abs)
		if err != nil {
			logger.Errorf("error opening shared file: %s", entry.FilePath)
			fs.handleError(w, r, err, http.StatusInternalServerError)
			return
		}
		defer file.Close()
		// Resolve the effective .goshs ACL for the file's directory instead of
		// handing sendFile an empty configFile{}. A zero ACL has Auth=="" and
		// Block==nil, so both the per-directory basic-auth and block-list guards
		// in sendFile would be skipped, streaming out a protected file on token
		// redemption with no credential (GHSA-mqvv-v9g7-4h3j). The directory
		// branch above already re-resolves the ACL per file via bulkDownload.
		config, aclErr := fs.findEffectiveACL(filepath.Dir(abs))
		if aclErr != nil {
			logger.Errorf("error reading file based access config: %+v", aclErr)
		}
		fs.sendFile(w, r, file, config)
	}
}

// snapshotSharedLinks returns a copy of the SharedLinks map for safe use in
// templates without holding the lock for the entire render.
func (fs *FileServer) snapshotSharedLinks() map[string]SharedLink {
	fs.sharedLinksMu.RLock()
	snapshot := make(map[string]SharedLink, len(fs.SharedLinks))
	maps.Copy(snapshot, fs.SharedLinks)
	fs.sharedLinksMu.RUnlock()
	return snapshot
}

func (fs *FileServer) sharedLinksCount() int {
	fs.sharedLinksMu.RLock()
	n := len(fs.SharedLinks)
	fs.sharedLinksMu.RUnlock()
	return n
}

func (fs *FileServer) DeleteShareHandler(w http.ResponseWriter, r *http.Request) {
	if _, hasToken := r.URL.Query()["token"]; !hasToken {
		http.Error(w, "error in token delete handler", http.StatusBadRequest)
		return
	}

	token := r.URL.Query().Get("token")
	fs.sharedLinksMu.Lock()
	delete(fs.SharedLinks, token)
	fs.sharedLinksMu.Unlock()

	fs.emitCollabEvent(r, http.StatusNoContent)
	logger.LogRequest(r, http.StatusNoContent, fs.Verbose, fs.Webhook, nil)

	w.WriteHeader(204)
	_, err := w.Write([]byte("shared link deleted successfully"))
	if err != nil {
		logger.Error(err)
	}
}

func (fs *FileServer) handleMkdir(w http.ResponseWriter, r *http.Request) {
	if !fs.Invisible {
		// if not read only or upload only create directory from mkdir query param
		if fs.ReadOnly || fs.UploadOnly {
			http.Error(w, "read only or upload only mode", http.StatusForbidden)
			return
		}

		// Get and sanitize path
		finalPath, err := sanitizePath(fs.Webroot, r.URL.Path)
		if err != nil {
			http.Error(w, "Invalid path", http.StatusBadRequest)
			return
		}

		// Never create a directory named .goshs (at any depth): it would mask
		// the ACL file of that folder. Mirrors the upload/PUT guards
		// (GHSA-mhxc-hfx2-7w79).
		if rel, relErr := filepath.Rel(fs.Webroot, finalPath); relErr != nil || containsACLName(rel) {
			http.Error(w, "Invalid path", http.StatusForbidden)
			return
		}

		// Enforce .goshs ACL (recursive: walks up to webroot)
		parentDir := filepath.Dir(finalPath)
		acl, aclErr := fs.findEffectiveACL(parentDir)
		if aclErr != nil {
			logger.Errorf("error reading file based access config: %+v", aclErr)
		}
		if ok := fs.applyCustomAuth(w, r, acl); !ok {
			return
		}

		// Create directory
		err = os.MkdirAll(finalPath, 0755)
		if err != nil {
			body := fs.emitCollabEvent(r, http.StatusInternalServerError)
			logger.LogRequest(r, http.StatusInternalServerError, fs.Verbose, fs.Webhook, body)
			logger.Errorf("Error creating directory %s: %+v", finalPath, err)
			return
		}

		body := fs.emitCollabEvent(r, http.StatusCreated)
		logger.LogRequest(r, http.StatusCreated, fs.Verbose, fs.Webhook, body)
		// Send success response
		w.WriteHeader(http.StatusCreated)
		_, err = w.Write([]byte("directory created successfully"))
		if err != nil {
			logger.Error(err)
		}
		return
	}

	fs.handleInvisible(w)
}

func (fs *FileServer) handleSMTPAttachment(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		body := fs.emitCollabEvent(r, http.StatusNotFound)
		logger.LogRequest(r, http.StatusNotFound, fs.Verbose, fs.Webhook, body)
		http.NotFound(w, r)
		return
	}

	a, ok := smtpattach.Get(id)
	if !ok {
		http.Error(w, "attachment not found or expired", http.StatusNotFound)
		return
	}

	safeName := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(a.Filename)
	w.Header().Set("Content-Type", a.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	// http.ServeContent adds Range support (resumable downloads of captured
	// attachments, which may be large) and sets Content-Length itself.
	http.ServeContent(w, r, a.Filename, a.StoredAt, bytes.NewReader(a.Data))
}

func (fs *FileServer) handleCatcherAPI(w http.ResponseWriter, req *http.Request, action string) {
	w.Header().Set("Content-Type", "application/json")

	switch action {
	case "list":
		listeners := fs.CatcherMgr.GetListeners()
		json.NewEncoder(w).Encode(listeners)

	case "start":
		if !fs.checkCSRF(w, req) {
			return
		}
		var body struct {
			IP   string `json:"ip"`
			Port int    `json:"port"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		if body.IP == "" {
			body.IP = "0.0.0.0"
		}
		if body.Port == 0 {
			http.Error(w, `{"error":"port required"}`, http.StatusBadRequest)
			return
		}
		info, err := fs.CatcherMgr.StartListener(body.IP, body.Port)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(info)

	case "stop":
		if !fs.checkCSRF(w, req) {
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		if err := fs.CatcherMgr.StopListener(body.ID); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case "kill-session":
		if !fs.checkCSRF(w, req) {
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		if err := fs.CatcherMgr.KillSession(body.ID); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, `{"error":"unknown action"}`, http.StatusBadRequest)
	}
}
