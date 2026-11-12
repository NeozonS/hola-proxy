//go:build !windows

package main

// ownsConsole is a no-op on non-Windows platforms: terminals there do not
// close on process exit, so there is nothing to work around.
func ownsConsole() bool {
	return false
}
