package sanity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"goshs.de/goshs/v2/options"
)

func TestSanitize_AbsolutePathUnchanged(t *testing.T) {
	opts := &options.Options{Webroot: "/absolute/path"}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, "/absolute/path", result.Webroot)
}

func TestSanitize_RelativePathBecomesAbsolute(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)

	opts := &options.Options{Webroot: "relative/path"}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.True(t, filepath.IsAbs(result.Webroot))
	require.Equal(t, filepath.Join(wd, "relative/path"), result.Webroot)
}

func TestSanitize_TrimsTrailingSlash(t *testing.T) {
	opts := &options.Options{Webroot: "/some/path/"}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, "/some/path", result.Webroot)
}

func TestSanitize_TrimsTrailingBackslash(t *testing.T) {
	opts := &options.Options{Webroot: `/some/path\`}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, "/some/path", result.Webroot)
}

func TestSanitize_DotBecomesAbsolute(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)

	opts := &options.Options{Webroot: "."}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, wd, result.Webroot)
}

func TestSanitize_UploadFolderDotBecomesAbsolute(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)

	// options.Parse and config.LoadConfig both default the upload folder to the
	// webroot before Sanitize runs, so "." is what a config file with
	// "directory": "." leaves behind.
	opts := &options.Options{Webroot: ".", UploadFolder: "."}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, wd, result.UploadFolder)
}

func TestSanitize_UploadFolderRelativeBecomesAbsolute(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)

	opts := &options.Options{Webroot: ".", UploadFolder: "relative/uploads"}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.True(t, filepath.IsAbs(result.UploadFolder))
	require.Equal(t, filepath.Join(wd, "relative/uploads"), result.UploadFolder)
}

func TestSanitize_UploadFolderAbsoluteUnchanged(t *testing.T) {
	opts := &options.Options{Webroot: ".", UploadFolder: "/absolute/uploads"}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, "/absolute/uploads", result.UploadFolder)
}

func TestSanitize_UploadFolderEmptyUnchanged(t *testing.T) {
	// An empty upload folder means "not configured". Filling it in is the job of
	// options.Parse and config.LoadConfig, which default it to the webroot, so
	// Sanitize must not turn it into the working directory behind their back.
	opts := &options.Options{Webroot: "/srv/share", UploadFolder: ""}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, "", result.UploadFolder)
}

func TestSanitize_UploadFolderTrailingSlashMatchesWebroot(t *testing.T) {
	// options.Parse copies the raw -d value into the upload folder before
	// Sanitize trims the webroot's trailing slash; both must end up equal.
	root := filepath.Join(t.TempDir(), "share")
	opts := &options.Options{Webroot: root + "/", UploadFolder: root + "/"}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, root, result.Webroot)
	require.Equal(t, result.Webroot, result.UploadFolder)
}

func TestSanitize_AbsolutePathsCleaned(t *testing.T) {
	root := t.TempDir()
	opts := &options.Options{
		Webroot:      root + "//sub/../share",
		UploadFolder: root + "//uploads/./",
	}
	result, err := Sanitize(opts)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "share"), result.Webroot)
	require.Equal(t, filepath.Join(root, "uploads"), result.UploadFolder)
}

// "-d /" used to trim to "" and resolve to the working directory.
func TestSanitize_FilesystemRootKept(t *testing.T) {
	for _, in := range []string{"/", "//"} {
		opts := &options.Options{Webroot: in, UploadFolder: in}
		result, err := Sanitize(opts)
		require.NoError(t, err)
		require.Equal(t, "/", result.Webroot, "webroot for %q", in)
		require.Equal(t, "/", result.UploadFolder, "upload folder for %q", in)
	}
}
