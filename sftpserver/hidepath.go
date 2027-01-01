package sftpserver

import (
	"io"
	"path"

	"github.com/pkg/sftp"
	"goshs.de/goshs/v2/utils"
)

// hidePathHandler backs --hide-webroot. Normally the session starts in the real
// webroot path, so "pwd" prints it, and the library sends error texts with full
// paths to the client. Here the session starts in "/" and errors are stripped.
type hidePathHandler struct {
	root string
	next sftp.Handlers
}

func hidePathHandlers(root string, next sftp.Handlers) sftp.Handlers {
	h := &hidePathHandler{root: root, next: next}
	return sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h}
}

// request returns a copy of r with real paths. sanitizePath strips one leading
// webroot from a path, so without this a client could confirm a guessed webroot
// by sending it. The library keeps using r, which must stay unchanged.
func (h *hidePathHandler) request(r *sftp.Request) *sftp.Request {
	c := r.WithContext(r.Context())
	c.Filepath = h.root + path.Clean("/"+r.Filepath)
	if r.Target != "" {
		c.Target = h.root + path.Clean("/"+r.Target)
	}
	return c
}

func (h *hidePathHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f, err := h.next.FileGet.Fileread(h.request(r))
	if err != nil {
		return nil, utils.HidePaths(err)
	}
	return &hidePathReader{f}, nil
}

func (h *hidePathHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	f, err := h.next.FilePut.Filewrite(h.request(r))
	if err != nil {
		return nil, utils.HidePaths(err)
	}
	return &hidePathWriter{f}, nil
}

func (h *hidePathHandler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	l, err := h.next.FileList.Filelist(h.request(r))
	if err != nil {
		return nil, utils.HidePaths(err)
	}
	return l, nil
}

func (h *hidePathHandler) Filecmd(r *sftp.Request) error {
	return utils.HidePaths(h.next.FileCmd.Filecmd(h.request(r)))
}

// The library closes the file through io.Closer, so both wrappers pass it on.
type hidePathReader struct{ io.ReaderAt }

func (f *hidePathReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.ReaderAt.ReadAt(p, off)
	return n, utils.HidePaths(err)
}

func (f *hidePathReader) Close() error { return closeHidden(f.ReaderAt) }

type hidePathWriter struct{ io.WriterAt }

func (f *hidePathWriter) WriteAt(p []byte, off int64) (int, error) {
	n, err := f.WriterAt.WriteAt(p, off)
	return n, utils.HidePaths(err)
}

func (f *hidePathWriter) Close() error { return closeHidden(f.WriterAt) }

func closeHidden(f any) error {
	if c, ok := f.(io.Closer); ok {
		return utils.HidePaths(c.Close())
	}
	return nil
}
