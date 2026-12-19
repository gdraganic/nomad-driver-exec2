// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build linux && arm64

package seccomp

import "golang.org/x/sys/unix"

const (
	archSupported  = true
	nativeArch     = unix.AUDIT_ARCH_AARCH64
	foreignNrFloor = 0

	// clone(flags, newsp, parent_tid, tls, child_tid)
	cloneFlagsArg = 0
)
