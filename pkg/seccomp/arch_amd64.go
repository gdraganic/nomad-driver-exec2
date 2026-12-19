// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build linux && amd64

package seccomp

import "golang.org/x/sys/unix"

const (
	archSupported = true
	nativeArch    = unix.AUDIT_ARCH_X86_64

	// x32 syscalls carry AUDIT_ARCH_X86_64 with this bit set in their
	// number: they are refused like any foreign ABI.
	foreignNrFloor = 0x40000000

	// clone(flags, newsp, parent_tid, child_tid, tls)
	cloneFlagsArg = 0
)
