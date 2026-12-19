// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package seccomp

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Install loads the filter enforcing p into the calling process, on every
// thread (SECCOMP_FILTER_FLAG_TSYNC), so that the task the shim starts next
// inherits it whichever thread forks. A process cannot remove a filter, and
// a filter is kept across fork and execve. Install sets no_new_privs, which a
// filter requires of an unprivileged caller. An inactive policy installs
// nothing.
func Install(p Policy) error {
	if !p.Active() {
		return nil
	}
	filter, err := Build(p)
	if err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl PR_SET_NO_NEW_PRIVS: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP,
		unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&prog)),
	)
	runtime.KeepAlive(filter)
	if errno != 0 {
		return fmt.Errorf("seccomp SET_MODE_FILTER: %w", errno)
	}
	if r != 0 {
		// with TSYNC, a positive return is the id of a thread that could not
		// be synchronized
		return fmt.Errorf("seccomp SET_MODE_FILTER: thread %d could not be synchronized", r)
	}
	return nil
}
