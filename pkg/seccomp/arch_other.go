// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build linux && !amd64 && !arm64

package seccomp

const (
	archSupported  = false
	nativeArch     = 0
	foreignNrFloor = 0
	cloneFlagsArg  = 0
)
