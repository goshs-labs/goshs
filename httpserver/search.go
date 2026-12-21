package httpserver

import (
	"encoding/json"
	"fmt"
	iofs "io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"goshs.de/goshs/v2/logger"
)

const (
	// searchMinTermLen is the shortest accepted search term (in runes). A
	// one-character term matches nearly everything and only burns a full walk.
	searchMinTermLen = 2
	// searchMaxResults caps the matches returned; the response is flagged as
	// truncated when more exist.
	searchMaxResults = 500
	// searchMaxVisited bounds the entries one search may walk, so a single
	// request cannot make the server traverse an arbitrarily large tree.
	searchMaxVisited = 200000
)

// searchResult is one match of a recursive ?search request.
type searchResult struct {
	Name         string `json:"name"`
	Path         string `json:"path"` // URL path from the webroot, "/"-separated, leading "/"
	IsDir        bool   `json:"is_dir"`
	IsSymlink    bool   `json:"is_symlink"`
	Size         int64  `json:"size_bytes"`
	LastModified int64  `json:"last_modified"`
}

type searchResponse struct {
	Results   []searchResult `json:"results"`
	Truncated bool           `json:"truncated"`
}

// search handles GET /?search=<term>: a case-insensitive file-name search over
// the whole webroot (always from the root, regardless of the request path).
//
// It reveals names from every directory, so it must hide exactly what the
// directory listing hides and never more permissively:
//   - the webroot's effective .goshs auth is applied up front (401 prompt);
//   - .goshs files and the chat sink (.goshs-chat) are never returned;
//   - block-listed entries (incl. "name/" folders) are skipped and blocked
//     folders are not descended into;
//   - a directory whose effective ACL the request does not satisfy may itself
//     match (the parent listing shows it too), but is never descended into;
//   - symlinks are reported but never followed (fs.WalkDir does not follow),
//     so the walk cannot leave the webroot.
func (fs *FileServer) search(w http.ResponseWriter, req *http.Request) {
	if fs.UploadOnly {
		fs.handleError(w, req, fmt.Errorf("%s", "search not allowed due to 'upload only' option"), http.StatusForbidden)
		return
	}

	term := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("search")))
	if utf8.RuneCountInString(term) < searchMinTermLen {
		fs.handleError(w, req, fmt.Errorf("search term must be at least %d characters", searchMinTermLen), http.StatusBadRequest)
		return
	}

	root := filepath.Clean(fs.Webroot)
	rootACL, err := fs.findEffectiveACL(root)
	if err != nil {
		logger.Errorf("error reading file based access config: %+v", err)
	}
	// applyCustomAuth has already written the 401 and the WWW-Authenticate
	// header on every failure path, so just stop here. Answering again renders
	// the error page a second time and logs the request twice.
	if ok := fs.applyCustomAuth(w, req, rootACL); !ok {
		return
	}

	resp := fs.searchTree(req, root, rootACL, term)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		logger.Errorf("error writing search response: %+v", err)
		return
	}
	body := fs.emitCollabEvent(req, http.StatusOK)
	logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, body)
}

// searchTree walks root and collects entries whose name contains term. rootACL
// is the (already enforced) effective ACL of root.
func (fs *FileServer) searchTree(req *http.Request, root string, rootACL configFile, term string) searchResponse {
	resp := searchResponse{Results: make([]searchResult, 0)}
	// Effective ACL per directory the walk has entered. A directory is only
	// entered after its ACL was found satisfied, so every cached ACL is one the
	// request satisfies.
	acls := map[string]configFile{root: rootACL}
	visited := 0

	walkErr := filepath.WalkDir(root, func(p string, d iofs.DirEntry, err error) error {
		if req.Context().Err() != nil {
			return filepath.SkipAll
		}
		if err != nil {
			// Unreadable entry: skip it (and its subtree), keep searching.
			if d != nil && d.IsDir() && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if p == root {
			return nil
		}
		visited++
		if visited > searchMaxVisited {
			resp.Truncated = true
			return filepath.SkipAll
		}

		name := d.Name()
		isDir := d.IsDir()

		// Never reveal the ACL file (credential hashes) or the chat sink —
		// both are hidden from the listing as well.
		if isACLFileName(name) || (isDir && name == chatDirName) {
			if isDir {
				return filepath.SkipDir
			}
			return nil
		}

		parentACL, ok := acls[filepath.Dir(p)]
		if !ok {
			// Cannot happen (parents are entered before children); fail closed.
			if isDir {
				return filepath.SkipDir
			}
			return nil
		}
		if blockListedEntry(parentACL.Block, name, isDir) {
			if isDir {
				return filepath.SkipDir
			}
			return nil
		}

		matched := strings.Contains(strings.ToLower(name), term)
		if matched {
			if len(resp.Results) >= searchMaxResults {
				resp.Truncated = true
				return filepath.SkipAll
			}
			resp.Results = append(resp.Results, newSearchResult(root, p, d))
		}

		if isDir {
			acl, aclErr := fs.findEffectiveACL(p)
			// findEffectiveACL fails closed (denyAllAuth) on error, which
			// aclSatisfied rejects, but be explicit about it.
			if aclErr != nil || !aclSatisfied(req, acl) {
				return filepath.SkipDir
			}
			acls[p] = acl
		}
		return nil
	})
	if walkErr != nil {
		logger.Errorf("search walk: %+v", walkErr)
	}
	return resp
}

func newSearchResult(root, p string, d iofs.DirEntry) searchResult {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		rel = d.Name()
	}
	r := searchResult{
		Name:      d.Name(),
		Path:      "/" + filepath.ToSlash(rel),
		IsDir:     d.IsDir(),
		IsSymlink: d.Type()&iofs.ModeSymlink != 0,
	}
	if info, err := d.Info(); err == nil {
		if !r.IsDir {
			r.Size = info.Size()
		}
		r.LastModified = info.ModTime().UTC().UnixMilli()
	}
	return r
}
