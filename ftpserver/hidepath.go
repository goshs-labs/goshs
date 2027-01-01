package ftpserver

import (
	"os"
	"path"
	"time"

	ftplib "github.com/fclairamb/ftpserverlib"
	"github.com/spf13/afero"
	"goshs.de/goshs/v2/utils"
)

// hidePathFs backs --hide-webroot. ftpserverlib puts the error text into its
// replies and afero's errors carry the real path, so every error is stripped.
// It wraps aclFs as the outermost layer and implements each method itself: an
// embedded afero.Fs would let a new method through unstripped.
type hidePathFs struct{ fs *aclFs }

var (
	_ afero.Fs                             = (*hidePathFs)(nil)
	_ ftplib.ClientDriverExtensionFileList = (*hidePathFs)(nil)
)

func hideFile(f afero.File, err error) (afero.File, error) {
	if err != nil {
		return nil, utils.HidePaths(err)
	}
	return &hidePathFile{f}, nil
}

func (h *hidePathFs) Name() string                           { return "goshs" }
func (h *hidePathFs) Create(name string) (afero.File, error) { return hideFile(h.fs.Create(name)) }
func (h *hidePathFs) Open(name string) (afero.File, error)   { return hideFile(h.fs.Open(name)) }
func (h *hidePathFs) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	return hideFile(h.fs.OpenFile(name, flag, perm))
}
func (h *hidePathFs) Mkdir(name string, perm os.FileMode) error {
	return utils.HidePaths(h.fs.Mkdir(name, perm))
}
func (h *hidePathFs) MkdirAll(name string, perm os.FileMode) error {
	return utils.HidePaths(h.fs.MkdirAll(name, perm))
}
func (h *hidePathFs) Remove(name string) error    { return utils.HidePaths(h.fs.Remove(name)) }
func (h *hidePathFs) RemoveAll(name string) error { return utils.HidePaths(h.fs.RemoveAll(name)) }
func (h *hidePathFs) Rename(oldname, newname string) error {
	return utils.HidePaths(h.fs.Rename(oldname, newname))
}
func (h *hidePathFs) Chmod(name string, mode os.FileMode) error {
	return utils.HidePaths(h.fs.Chmod(name, mode))
}
func (h *hidePathFs) Chown(name string, uid, gid int) error {
	return utils.HidePaths(h.fs.Chown(name, uid, gid))
}
func (h *hidePathFs) Chtimes(name string, atime, mtime time.Time) error {
	return utils.HidePaths(h.fs.Chtimes(name, atime, mtime))
}

func (h *hidePathFs) Stat(name string) (os.FileInfo, error) {
	info, err := h.fs.Stat(name)
	if err != nil {
		return nil, utils.HidePaths(err)
	}
	// The root's own name is the webroot folder's name (MLST /).
	if path.Clean("/"+name) == "/" {
		info = rootInfo{info}
	}
	return info, nil
}

func (h *hidePathFs) ReadDir(name string) ([]os.FileInfo, error) {
	infos, err := h.fs.ReadDir(name)
	return infos, utils.HidePaths(err)
}

type rootInfo struct{ os.FileInfo }

func (rootInfo) Name() string { return "/" }

// hidePathFile strips the errors of an open file, e.g. reading a directory.
type hidePathFile struct{ afero.File }

func (f *hidePathFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	return n, utils.HidePaths(err)
}

func (f *hidePathFile) Write(p []byte) (int, error) {
	n, err := f.File.Write(p)
	return n, utils.HidePaths(err)
}

func (f *hidePathFile) Seek(offset int64, whence int) (int64, error) {
	n, err := f.File.Seek(offset, whence)
	return n, utils.HidePaths(err)
}

func (f *hidePathFile) Close() error { return utils.HidePaths(f.File.Close()) }

func (f *hidePathFile) Readdir(count int) ([]os.FileInfo, error) {
	infos, err := f.File.Readdir(count)
	return infos, utils.HidePaths(err)
}
