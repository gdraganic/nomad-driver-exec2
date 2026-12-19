// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package seccomp

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// ErrUnsupportedArch is returned by Build on an architecture the filter has
// no syscall table for.
var ErrUnsupportedArch = errors.New("seccomp restrictions are not supported on this architecture")

// struct seccomp_data offsets: nr, arch, then the six 64-bit arguments. The
// filter reads an argument's low 32 bits, which on the little-endian
// architectures supported here come first.
const (
	offsetNr   = 0
	offsetArch = 4
	offsetArgs = 16
)

// Namespace flags. clone(2) cannot carry CLONE_NEWTIME, which shares its bit
// with the exit signal in clone's low byte.
const (
	cloneNamespaces = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS |
		unix.CLONE_NEWIPC | unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET
	unshareNamespaces = cloneNamespaces | unix.CLONE_NEWTIME
)

func retErrno(errno unix.Errno) uint32 {
	return unix.SECCOMP_RET_ERRNO | (uint32(errno) & unix.SECCOMP_RET_DATA)
}

// Build returns the filter enforcing p, as classic BPF instructions over
// struct seccomp_data. Anything p does not restrict is allowed. A syscall
// made through a foreign ABI (i386 or x32 on amd64) kills the process: the
// rules below hold for the native syscall numbers only, and a foreign ABI
// would bypass them.
func Build(p Policy) ([]unix.SockFilter, error) {
	if !archSupported {
		return nil, ErrUnsupportedArch
	}
	a := new(assembler)

	a.load(offsetArch)
	a.jumpIfEqual(nativeArch, "", "kill")
	a.load(offsetNr)
	if foreignNrFloor != 0 {
		a.jumpIfGreaterOrEqual(foreignNrFloor, "kill", "")
	}
	if p.RestrictFamilies {
		a.jumpIfEqual(unix.SYS_SOCKET, "socket", "")
		a.jumpIfEqual(unix.SYS_SOCKETPAIR, "socket", "")
	}
	if p.RestrictNamespaces {
		a.jumpIfEqual(unix.SYS_UNSHARE, "unshare", "")
		a.jumpIfEqual(unix.SYS_CLONE, "clone", "")
		a.jumpIfEqual(unix.SYS_CLONE3, "enosys", "")
		a.jumpIfEqual(unix.SYS_SETNS, "eperm", "")
	}
	a.ret(unix.SECCOMP_RET_ALLOW)

	if p.RestrictFamilies {
		a.label("socket")
		a.load(offsetArgs) // domain
		for _, f := range p.Families {
			a.jumpIfEqual(f, "allow", "")
		}
		a.ret(retErrno(unix.EAFNOSUPPORT))
	}
	if p.RestrictNamespaces {
		a.label("unshare")
		a.load(offsetArgs) // flags
		a.jumpIfAnySet(unshareNamespaces, "eperm", "allow")
		a.label("clone")
		a.load(offsetArgs + 8*cloneFlagsArg)
		a.jumpIfAnySet(cloneNamespaces, "eperm", "allow")
		a.label("enosys")
		a.ret(retErrno(unix.ENOSYS))
		a.label("eperm")
		a.ret(retErrno(unix.EPERM))
	}
	a.label("allow")
	a.ret(unix.SECCOMP_RET_ALLOW)
	a.label("kill")
	a.ret(unix.SECCOMP_RET_KILL_PROCESS)

	return a.assemble()
}

// assembler builds a BPF program whose forward jumps name labels; assemble
// resolves them to relative offsets.
type assembler struct {
	ins    []unix.SockFilter
	jumps  []jump
	labels map[string]int
}

type jump struct {
	at     int
	jt, jf string
}

func (a *assembler) emit(code uint16, k uint32) {
	a.ins = append(a.ins, unix.SockFilter{Code: code, K: k})
}

func (a *assembler) load(offset uint32) {
	a.emit(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offset)
}

func (a *assembler) ret(k uint32) {
	a.emit(unix.BPF_RET|unix.BPF_K, k)
}

// jumpTo emits a conditional jump; an empty label means the next instruction.
func (a *assembler) jumpTo(op uint16, k uint32, jt, jf string) {
	a.jumps = append(a.jumps, jump{at: len(a.ins), jt: jt, jf: jf})
	a.emit(unix.BPF_JMP|op|unix.BPF_K, k)
}

func (a *assembler) jumpIfEqual(k uint32, jt, jf string) { a.jumpTo(unix.BPF_JEQ, k, jt, jf) }

func (a *assembler) jumpIfGreaterOrEqual(k uint32, jt, jf string) {
	a.jumpTo(unix.BPF_JGE, k, jt, jf)
}

func (a *assembler) jumpIfAnySet(k uint32, jt, jf string) { a.jumpTo(unix.BPF_JSET, k, jt, jf) }

func (a *assembler) label(name string) {
	if a.labels == nil {
		a.labels = map[string]int{}
	}
	a.labels[name] = len(a.ins)
}

func (a *assembler) offset(from int, label string) (uint8, error) {
	if label == "" {
		return 0, nil
	}
	to, ok := a.labels[label]
	if !ok {
		return 0, fmt.Errorf("seccomp: undefined label %q", label)
	}
	d := to - (from + 1)
	if d < 0 || d > 255 {
		return 0, fmt.Errorf("seccomp: jump to %q out of range (%d)", label, d)
	}
	return uint8(d), nil
}

func (a *assembler) assemble() ([]unix.SockFilter, error) {
	for _, j := range a.jumps {
		jt, err := a.offset(j.at, j.jt)
		if err != nil {
			return nil, err
		}
		jf, err := a.offset(j.at, j.jf)
		if err != nil {
			return nil, err
		}
		a.ins[j.at].Jt, a.ins[j.at].Jf = jt, jf
	}
	return a.ins, nil
}

// Supported reports whether Build has a syscall table for this architecture.
func Supported() bool {
	return archSupported
}
