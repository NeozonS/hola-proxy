//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetConsoleProcessList = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")

// ownsConsole reports whether this process is the only process attached to
// its console. That is the signature of an exe launched by double-clicking
// in Explorer: Windows creates a fresh console for it alone, and the window
// vanishes the moment the process exits, taking any error message with it.
// When launched from a terminal, the shell process is attached too, so the
// count is higher and output stays readable without any pause.
func ownsConsole() bool {
	var pids [2]uint32
	n, _, _ := procGetConsoleProcessList.Call(
		uintptr(unsafe.Pointer(&pids[0])),
		uintptr(len(pids)),
	)
	if n == 0 {
		return false // no console attached at all (service, redirected I/O)
	}
	return n == 1
}
