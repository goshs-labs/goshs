//go:build windows

package httpserver

import "os"

func copyOwner(*os.File, os.FileInfo) {}
