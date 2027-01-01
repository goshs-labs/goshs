package utils

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// errHostPath replaces an error whose text would reveal a path on the host.
var errHostPath = errors.New("operation failed")

// MentionsPath reports whether msg may contain a file system path. It errs on
// the side of yes: any slash or backslash counts, except the " / " that some
// messages use as "or".
func MentionsPath(msg string) bool {
	return strings.ContainsAny(strings.ReplaceAll(msg, " / ", ""), `/\`)
}

// HidePaths returns err without the host paths the os package puts into its
// errors ("open /srv/www/x: permission denied"), for protocols that send the
// error text to the client (--hide-webroot). The cause is returned bare, so
// os.IsNotExist, os.IsPermission and errno checks keep working.
func HidePaths(err error) error {
	if err == nil {
		return nil
	}
	// One text for every missing file: an ACL denial posing as one must not
	// read differently from the real thing.
	if errors.Is(err, fs.ErrNotExist) {
		return fs.ErrNotExist
	}
	var pathErr *fs.PathError
	var linkErr *os.LinkError
	switch {
	case errors.As(err, &pathErr):
		err = pathErr.Err
	case errors.As(err, &linkErr):
		err = linkErr.Err
	}
	if MentionsPath(err.Error()) {
		return errHostPath
	}
	return err
}
