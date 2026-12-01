package httpserver

import (
	"mime"
	"net/http"
)

// untrustedContentCSP is sent with every served webroot file. Files in the
// webroot may be planted by any uploader (anonymous on open / --upload-only
// deployments), so an uploaded .html/.svg must not run script in the goshs
// origin, where it could read the CSRF token and act with the viewer's cached
// basic-auth credentials (GHSA-7768-5mfg-ph68).
//
// `sandbox` without `allow-same-origin` puts the document in an opaque origin:
// scripts, forms and popups still work, so hosted PoC/payload pages behave as
// before, but requests back to goshs carry `Origin: null` and are rejected by
// checkCSRF and the websocket origin check, and no goshs response is readable.
const untrustedContentCSP = "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads"

// applyUntrustedContentHeaders sets the sandbox CSP for a served file whose
// Content-Type is already in h. PDFs are exempt: Chromium refuses to render a
// PDF in a sandboxed document (it would break the preview iframe), and its
// viewer does not execute in the serving origin anyway.
//
// Deliberately no `X-Content-Type-Options: nosniff`: the CSP already covers
// every non-PDF response (incl. ones a browser sniffs as HTML), and nosniff
// would make browsers refuse `<script src>` loads of extensionless / .txt /
// polyglot payloads — a core pentest use of goshs.
func applyUntrustedContentHeaders(h http.Header) {
	if mt, _, _ := mime.ParseMediaType(h.Get("Content-Type")); mt == "application/pdf" {
		return
	}
	h.Set("Content-Security-Policy", untrustedContentCSP)
}

// untrustedContentWriter applies applyUntrustedContentHeaders once the wrapped
// handler has chosen its Content-Type (used for WebDAV GET, where the library
// picks the type).
type untrustedContentWriter struct {
	http.ResponseWriter
	done bool
}

func (u *untrustedContentWriter) WriteHeader(code int) {
	if !u.done {
		u.done = true
		applyUntrustedContentHeaders(u.Header())
	}
	u.ResponseWriter.WriteHeader(code)
}

func (u *untrustedContentWriter) Write(b []byte) (int, error) {
	if !u.done {
		if u.Header().Get("Content-Type") == "" {
			u.Header().Set("Content-Type", http.DetectContentType(b))
		}
		u.WriteHeader(http.StatusOK)
	}
	return u.ResponseWriter.Write(b)
}

// untrustedContentMiddleware wraps GET/HEAD responses with the untrusted
// content headers.
func untrustedContentMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w = &untrustedContentWriter{ResponseWriter: w}
		}
		next.ServeHTTP(w, r)
	})
}
