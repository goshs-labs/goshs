package httpserver

import (
	"archive/zip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"goshs.de/goshs/v2/logger"
)

// prepareWrite enforces the ACL for dir and applies the upload size limit.
// Returns false if the request has already been rejected.
func (fs *FileServer) prepareWrite(w http.ResponseWriter, req *http.Request, dir string) bool {
	acl, aclErr := fs.findEffectiveACL(dir)
	if aclErr != nil {
		logger.Errorf("error reading file based access config: %+v", aclErr)
	}
	if ok := fs.applyCustomAuth(w, req, acl); !ok {
		return false
	}
	if fs.MaxUpload > 0 {
		req.Body = http.MaxBytesReader(w, req.Body, fs.MaxUpload)
	}
	return true
}

// writeBlockListed reports whether absPath is hidden by the .goshs block list
// governing it (a block-listed file name, or a "name/"-blocked folder). Every
// other access path treats such a target as non-existent, so HTTP writes must
// refuse it too instead of overwriting it (GHSA-jghp-446c-v7gp). An unreadable
// ACL fails closed.
func (fs *FileServer) writeBlockListed(absPath string) bool {
	acl, err := fs.findEffectiveACL(filepath.Dir(absPath))
	if err != nil {
		return true
	}
	return blockListedPath(acl.Block, absPath) || fs.dirBlockListed(absPath)
}

// put handles the PUT request to upload files
func (fs *FileServer) put(w http.ResponseWriter, req *http.Request) {
	if !fs.checkCSRF(w, req) {
		return
	}
	if fs.ReadOnly {
		fs.handleError(w, req, fmt.Errorf("%s", "Upload not allowed due to 'read only' option"), http.StatusForbidden)
		return
	}
	savepath, err := sanitizePath(fs.UploadFolder, req.URL.Path)
	if err != nil {
		fs.handleError(w, req, err, http.StatusBadRequest)
		return
	}

	// Block overwriting the .goshs ACL file, including its trailing-dot/space
	// and 8.3 alias spellings, which Windows opens as the real file
	// (GHSA-8v6q-gvgc-m3vq).
	if isACLFilePath(savepath) {
		fs.handleError(w, req, fmt.Errorf("cannot overwrite ACL file"), http.StatusForbidden)
		return
	}

	// Overwriting an existing file with O_TRUNC destroys its previous contents,
	// which is a deletion. Block it under --no-delete / --upload-only, mirroring
	// the WebDAV PUT/COPY overwrite guard. Creating a new file stays allowed.
	if fs.UploadOnly || fs.NoDelete {
		if info, statErr := os.Stat(savepath); statErr == nil && !info.IsDir() {
			fs.handleError(w, req, fmt.Errorf("%s", "Overwriting existing files is not allowed due to 'no delete' / 'upload only' option"), http.StatusForbidden)
			return
		}
	}

	// Enforce .goshs ACL and upload size limit
	if !fs.prepareWrite(w, req, filepath.Dir(savepath)) {
		return
	}

	// Refuse block-listed targets like read/DELETE/WebDAV do (same 404).
	if fs.writeBlockListed(savepath) {
		fs.handleError(w, req, fmt.Errorf("open %s: no such file or directory", savepath), http.StatusNotFound)
		return
	}

	if err := fs.replaceFile(savepath, req.Body); err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.As(err, &maxErr):
			fs.handleError(w, req, fmt.Errorf("upload exceeds size limit (%d bytes)", fs.MaxUpload), http.StatusRequestEntityTooLarge)
		case (fs.UploadOnly || fs.NoDelete) && errors.Is(err, os.ErrExist):
			// created by someone else since the Stat above
			fs.handleError(w, req, fmt.Errorf("%s", "Overwriting existing files is not allowed due to 'no delete' / 'upload only' option"), http.StatusForbidden)
		default:
			logger.Errorf("Error writing file %s to disk: %+v", savepath, err)
			fs.handleError(w, req, err, http.StatusInternalServerError)
		}
		return
	}

	// Log request
	_ = fs.emitCollabEvent(req, http.StatusOK)
	logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, nil)
}

// replaceFile writes body to a temp file and renames it to savepath when done,
// so an existing file survives a failed upload.
func (fs *FileServer) replaceFile(savepath string, body io.Reader) error {
	// Follow symlinks, the rename would replace the link otherwise.
	if resolved, err := filepath.EvalSymlinks(savepath); err == nil {
		savepath = resolved
	}

	mode := os.FileMode(0644)
	info, statErr := os.Stat(savepath)
	if statErr == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", savepath)
		}
		// Rename ignores the permissions of the target, so check that we
		// could write to it.
		// disable G304 (CWE-22): Potential file inclusion via variable
		// #nosec G304
		existing, err := os.OpenFile(savepath, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		if err := existing.Close(); err != nil {
			return err
		}
		mode = info.Mode().Perm()
	}

	// Not os.CreateTemp, new files should get their mode from the umask.
	tmpPath := filepath.Join(filepath.Dir(savepath), ".goshs-put-"+rand.Text()+".tmp")
	// #nosec G304
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath)
	if statErr == nil {
		// chown first, it may clear mode bits
		copyOwner(tmp, info)
		_ = tmp.Chmod(mode)
	}

	if _, err := io.Copy(tmp, body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if fs.UploadOnly || fs.NoDelete {
		return finalizeNoClobber(tmpPath, savepath)
	}
	return os.Rename(tmpPath, savepath)
}

// upload handles the POST request to upload files
func (fs *FileServer) upload(w http.ResponseWriter, req *http.Request) {
	if !fs.checkCSRF(w, req) {
		return
	}
	if fs.ReadOnly {
		fs.handleError(w, req, fmt.Errorf("%s", "Upload not allowed due to 'read only' option"), http.StatusForbidden)
		return
	}
	// Derive and sanitize the target directory (strip trailing "/upload" from URL).
	upathDir := strings.TrimSuffix(req.URL.Path, "/upload")
	targetDir, err := sanitizePath(fs.UploadFolder, upathDir)
	if err != nil {
		fs.handleError(w, req, err, http.StatusBadRequest)
		return
	}

	// Enforce .goshs ACL and upload size limit
	if !fs.prepareWrite(w, req, targetDir) {
		return
	}

	reader, err := req.MultipartReader()
	if err != nil {
		logger.Errorf("reading multipart request: %+v", err)
		fs.handleError(w, req, err, http.StatusBadRequest)
		return
	}

	// Folder uploads can place parts in subdirectories of targetDir, each of
	// which may carry its own .goshs auth. Cache the per-directory verdict so a
	// large folder does not pay a bcrypt compare per file.
	nestedACLOK := map[string]bool{}
	total, saved := 0, 0

	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				fs.handleError(w, req, fmt.Errorf("upload exceeds size limit (%d bytes)", fs.MaxUpload), http.StatusRequestEntityTooLarge)
			} else {
				logger.Errorf("reading multipart part: %+v", err)
				fs.handleError(w, req, err, http.StatusBadRequest)
			}
			return
		}
		if part.FileName() == "" {
			continue // skip form fields
		}
		total++

		// Determine the (possibly nested) upload path. part.FileName() applies
		// filepath.Base, which discards the directory prefix a folder upload
		// carries in the multipart filename (browsers send webkitRelativePath,
		// e.g. "subdir/file.txt"). Parse the raw Content-Disposition filename
		// instead so the subdirectory tree is preserved; fall back to the
		// base name when the header cannot be parsed.
		rawName := part.FileName()
		if cd := part.Header.Get("Content-Disposition"); cd != "" {
			if _, params, perr := mime.ParseMediaType(cd); perr == nil {
				if fn := params["filename"]; fn != "" {
					rawName = fn
				}
			}
		}

		// Resolve and traversal-check the destination in one step. sanitizePath
		// cleans the relative path and guarantees the result stays within
		// targetDir, so any ".." smuggled through a crafted webkitRelativePath is
		// neutralised while legitimate subdirectories are kept.
		finalPath, perr := sanitizePath(targetDir, rawName)
		if perr != nil {
			logger.Warnf("blocked upload escaping target directory: %q", rawName)
			continue
		}

		// Reject names that resolve to the target directory itself
		// (empty, ".", ".." after cleaning).
		if finalPath == filepath.Clean(targetDir) {
			logger.Warnf("blocked upload with invalid filename %q", rawName)
			continue
		}

		// Block creating or shadowing the .goshs ACL file anywhere along the
		// path (both a file named .goshs and a directory that would mask one).
		rel, relErr := filepath.Rel(targetDir, finalPath)
		if relErr != nil {
			logger.Warnf("blocked upload with invalid path %q", rawName)
			continue
		}
		if containsACLName(rel) || containsACLAlias(targetDir, rel) {
			logger.Warnf("blocked attempt to upload path containing .goshs: %q", rawName)
			continue
		}

		// prepareWrite only evaluated targetDir's ACL, and findEffectiveACL walks
		// upwards, so a .goshs in a subdirectory the part lands in was never
		// consulted (GHSA-625w-3rc8-3c3h). Evaluate the real destination; a
		// not-yet-existing nested dir inherits its nearest existing ancestor.
		destDir := filepath.Dir(finalPath)
		if destDir != filepath.Clean(targetDir) {
			ok, seen := nestedACLOK[destDir]
			if !seen {
				acl, aclErr := fs.findEffectiveACL(destDir)
				if aclErr != nil {
					logger.Errorf("error reading file based access config: %+v", aclErr)
				}
				ok = aclErr == nil && aclSatisfied(req, acl)
				nestedACLOK[destDir] = ok
			}
			if !ok {
				logger.Warnf("blocked nested upload into ACL-protected directory: %q", rawName)
				continue
			}
		}

		// A block-listed name is non-existent on every other path; never let
		// the final rename replace it (GHSA-jghp-446c-v7gp).
		if fs.writeBlockListed(finalPath) {
			logger.Warnf("blocked upload onto block-listed path: %q", rawName)
			continue
		}

		// The final os.Rename clobbers any existing same-named file, destroying
		// its contents. Skip such overwrites under --no-delete / --upload-only,
		// matching the WebDAV PUT/COPY overwrite guard; new files still upload.
		if fs.UploadOnly || fs.NoDelete {
			if info, statErr := os.Stat(finalPath); statErr == nil && !info.IsDir() {
				logger.Warnf("blocked overwrite of existing file %q due to 'no delete' / 'upload only' option", finalPath)
				continue
			}
		}

		// Create any intermediate subdirectories the relative path requires
		// (folder uploads). The parent is guaranteed to stay within targetDir by
		// the sanitizePath check above.
		if err := os.MkdirAll(filepath.Dir(finalPath), 0755); err != nil {
			logger.Errorf("creating upload subdirectory: %+v", err)
			fs.handleError(w, req, err, http.StatusInternalServerError)
			return
		}

		// Stage into a unique temp file. The former fixed finalPath+"~" was
		// truncated by os.Create and consumed by the rename, destroying an
		// unrelated pre-existing "<name>~" even under --no-delete
		// (GHSA-5q79-f559-j56x), and let concurrent uploads collide.
		dst, err := os.CreateTemp(filepath.Dir(finalPath), "."+filepath.Base(finalPath)+".*.tmp")
		if err != nil {
			logger.Errorf("creating temp file: %+v", err)
			fs.handleError(w, req, err, http.StatusInternalServerError)
			return
		}
		tempPath := dst.Name()
		// CreateTemp uses 0600; keep the previous upload permissions.
		_ = dst.Chmod(0644)

		// Write in chunks
		buf := make([]byte, chunkSize)
		var totalWritten int64
		for {
			n, readErr := part.Read(buf)
			if n > 0 {
				written, writeErr := dst.Write(buf[:n])
				if writeErr != nil || written != n {
					dst.Close()
					os.Remove(tempPath)
					logger.Errorf("writing file to disk: %+v", writeErr)
					fs.handleError(w, req, writeErr, http.StatusInternalServerError)
					return
				}
				totalWritten += int64(written)
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				dst.Close()
				os.Remove(tempPath)
				var maxErr *http.MaxBytesError
				if errors.As(readErr, &maxErr) {
					fs.handleError(w, req, fmt.Errorf("upload exceeds size limit (%d bytes)", fs.MaxUpload), http.StatusRequestEntityTooLarge)
				} else {
					logger.Errorf("reading uploaded data: %+v", readErr)
					fs.handleError(w, req, readErr, http.StatusBadRequest)
				}
				return
			}
		}

		// Ensure file is flushed and closed
		if err := dst.Sync(); err != nil {
			dst.Close()
			os.Remove(tempPath)
			logger.Errorf("syncing file: %+v", err)
			fs.handleError(w, req, err, http.StatusInternalServerError)
			return
		}
		if err := dst.Close(); err != nil {
			os.Remove(tempPath)
			logger.Errorf("closing file: %+v", err)
			fs.handleError(w, req, err, http.StatusInternalServerError)
			return
		}

		// Move into place. Under --no-delete / --upload-only the target must
		// not be clobbered even if it appeared after the Stat check above
		// (concurrent upload), so finalize without replacing.
		if fs.UploadOnly || fs.NoDelete {
			if err := finalizeNoClobber(tempPath, finalPath); errors.Is(err, os.ErrExist) {
				logger.Warnf("not storing upload %q: %+v", finalPath, err)
				continue
			} else if err != nil {
				logger.Errorf("storing upload: %+v", err)
				fs.handleError(w, req, err, http.StatusInternalServerError)
				return
			}
		} else if err := os.Rename(tempPath, finalPath); err != nil {
			os.Remove(tempPath)
			logger.Errorf("renaming file: %+v", err)
			fs.handleError(w, req, err, http.StatusInternalServerError)
			return
		}

		// Webhook
		logger.HandleWebhookSend(fmt.Sprintf("[WEB] File uploaded: %s", fs.displayPath(finalPath)), "upload", fs.Webhook)
		saved++
	}

	if saved < total {
		fs.handleError(w, req, fmt.Errorf("%d of %d files were refused and not saved", total-saved, total), http.StatusForbidden)
		return
	}

	// Log request
	body := fs.emitCollabEvent(req, http.StatusOK)
	logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, body)

	// Redirect back from where we came from
	http.Redirect(w, req, upathDir, http.StatusSeeOther)
}

// finalizeNoClobber moves tempPath to finalPath, failing (and discarding the
// temp file) if finalPath already exists. os.Link is atomic and fails with
// EEXIST instead of replacing; on filesystems without hard links (FAT, some
// network shares) it falls back to an O_EXCL create plus copy.
func finalizeNoClobber(tempPath, finalPath string) error {
	defer os.Remove(tempPath)
	err := os.Link(tempPath, finalPath)
	if err == nil || os.IsExist(err) {
		return err
	}
	// disable G304 (CWE-22): Potential file inclusion via variable
	// #nosec G304
	src, err := os.Open(tempPath)
	if err != nil {
		return err
	}
	defer src.Close()
	// #nosec G302 G304
	dst, err := os.OpenFile(finalPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		os.Remove(finalPath)
		return err
	}
	if err := dst.Close(); err != nil {
		os.Remove(finalPath)
		return err
	}
	return nil
}

// bulkDownload will provide zip archived download bundle of multiple selected files
func (fs *FileServer) bulkDownload(w http.ResponseWriter, req *http.Request) {
	if fs.UploadOnly {
		fs.handleError(w, req, fmt.Errorf("%s", "Bulk download not allowed due to 'upload only' option"), http.StatusForbidden)
		return
	}
	// make slice and query files from request
	var filesCleaned []string
	files := req.URL.Query()["file"]

	// Handle if no files are selected
	if len(files) == 0 {
		fs.handleError(w, req, errors.New("you need to select a file before you can download a zip archive"), 404)
		return
	}

	// Validate each path, enforce .goshs ACL, and collect absolute paths.
	// ACL checks must happen here, before any response headers are written,
	// so that applyCustomAuth/handleError can still send a proper HTTP error.
	for _, file := range files {
		absPath, err := sanitizePath(fs.Webroot, file)
		if err != nil {
			continue
		}
		// Determine the directory whose ACL governs this selection. For a
		// directory we must start the (upward-walking) ACL lookup at the
		// directory itself, otherwise a .goshs placed *inside* the selected
		// directory would be ignored. For a file we start at its parent.
		governing := absPath
		if info, statErr := os.Stat(absPath); statErr != nil || !info.IsDir() {
			governing = filepath.Dir(absPath)
		}
		// findEffectiveACL fails closed: on error the ACL carries denyAllAuth,
		// so it must still be applied rather than skipped
		// (GHSA-3q39-wmcx-q397).
		acl, aclErr := fs.findEffectiveACL(governing)
		if aclErr != nil {
			logger.Errorf("error reading file based access config: %+v", aclErr)
		}
		if ok := fs.applyCustomAuth(w, req, acl); !ok {
			return
		}
		if blockListedPath(acl.Block, absPath) || fs.dirBlockListed(absPath) {
			fs.handleError(w, req, fmt.Errorf("requested file is blocked"), http.StatusNotFound)
			return
		}
		filesCleaned = append(filesCleaned, absPath)
	}

	// Construct filename to download
	filename := fmt.Sprintf("%d_goshs_download.zip", time.Now().Unix())

	// Set header and serve file
	contentDispo := fmt.Sprintf("attachment; filename=\"%s\"", filename)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", contentDispo)
	w.Header().Set("Content-Transfer-Encoding", "binary")
	w.Header().Set("Expires", "0")

	// Define Zip writer
	resultZip := zip.NewWriter(w)
	defer resultZip.Close()

	// Path walker for recursion
	walker := func(walkPath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			// Do not descend into a folder hidden by a "name/" block entry —
			// zipping a parent otherwise exported it whole without the caller
			// needing to know its name (GHSA-5v54-7vcp-2f4h).
			if fs.dirBlockListed(walkPath) {
				return filepath.SkipDir
			}
			return nil
		}

		// Never include the ACL config file itself — it contains credential hashes.
		// walkPath comes from filepath.Walk (canonical names), but normalize for
		// consistency with the rest of the block/ACL enforcement.
		if isACLFileName(filepath.Base(walkPath)) {
			return nil
		}
		// Skip the chat's on-disk sink (uploads + persisted log); it is hidden
		// from the listing and shouldn't be swept into a bulk archive.
		if strings.Contains(walkPath, string(os.PathSeparator)+chatDirName+string(os.PathSeparator)) {
			return nil
		}

		// Re-enforce the effective ACL for this file's own directory. The
		// top-level selection was already checked above, but filepath.Walk
		// descends into nested directories that may carry their own restrictive
		// .goshs (auth or block list). Response headers are already written at
		// this point, so we cannot prompt — silently skip files the caller is
		// not allowed to read instead of leaking them into the archive.
		// An unreadable ACL denies (GHSA-3q39-wmcx-q397): skip the file.
		acl, aclErr := fs.findEffectiveACL(filepath.Dir(walkPath))
		if aclErr != nil || !aclSatisfied(req, acl) {
			return nil
		}
		if blockListed(acl.Block, filepath.Base(walkPath)) {
			return nil
		}

		// disable G304 (CWE-22): Potential file inclusion via variable
		// #nosec G304
		file, err := os.Open(walkPath)
		if err != nil {
			return err
		}
		// disable G307 (CWE-703): Deferring unsafe method "Close" on type "*os.File"
		// #nosec G307
		defer file.Close()

		// walkPath is fs.Webroot + file relative path
		// this would result in a lot of nested folders
		// so we only keep the path relative to fs.Webroot in the zip file.
		// Zip entry names use forward slashes on every platform.
		zippath, err := filepath.Rel(fs.Webroot, walkPath)
		if err != nil {
			return err
		}
		header := &zip.FileHeader{
			Name:     filepath.ToSlash(zippath),
			Method:   zip.Deflate,
			Modified: info.ModTime(),
		}
		f, err := resultZip.CreateHeader(header)
		if err != nil {
			return err
		}

		_, err = io.Copy(f, file)
		if err != nil {
			return err
		}

		return nil
	}

	// Loop over files and add to zip (filesCleaned contains validated absolute paths)
	for _, file := range filesCleaned {
		err := filepath.Walk(file, walker)
		if err != nil {
			logger.Errorf("creating zip file: %+v", err)
		}
	}

	// Close Zip Writer and Flush to http.ResponseWriter
	if err := resultZip.Close(); err != nil {
		logger.Error(err)
	} else {
		body := fs.emitCollabEvent(req, http.StatusOK)
		logger.LogRequest(req, http.StatusOK, fs.Verbose, fs.Webhook, body)
	}
}
