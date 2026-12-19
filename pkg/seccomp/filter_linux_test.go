// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package seccomp

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/shoenig/test/must"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// run executes the filter for one syscall in a classic BPF interpreter and
// returns its verdict. x/net/bpf loads 32-bit words in network byte order
// while seccomp loads them in host order, so each word of struct
// seccomp_data is written big-endian at its offset here: the filter only
// loads whole 32-bit words, and reads the same values either way.
func run(t *testing.T, filter []unix.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	raw := make([]bpf.RawInstruction, len(filter))
	for i, f := range filter {
		raw[i] = bpf.RawInstruction{Op: f.Code, Jt: f.Jt, Jf: f.Jf, K: f.K}
	}
	prog, ok := bpf.Disassemble(raw)
	must.True(t, ok)
	vm, err := bpf.NewVM(prog)
	must.NoError(t, err)

	data := make([]byte, 64)
	binary.BigEndian.PutUint32(data[offsetNr:], nr)
	binary.BigEndian.PutUint32(data[offsetArch:], arch)
	for i, a := range args {
		binary.BigEndian.PutUint32(data[offsetArgs+8*i:], uint32(a))       // low half
		binary.BigEndian.PutUint32(data[offsetArgs+8*i+4:], uint32(a>>32)) // high half
	}
	v, err := vm.Run(data)
	must.NoError(t, err)
	return uint32(v)
}

func build(t *testing.T, p Policy) []unix.SockFilter {
	t.Helper()
	f, err := Build(p)
	must.NoError(t, err)
	return f
}

var (
	allow   = uint32(unix.SECCOMP_RET_ALLOW)
	kill    = uint32(unix.SECCOMP_RET_KILL_PROCESS)
	afnosup = retErrno(unix.EAFNOSUPPORT)
	eperm   = retErrno(unix.EPERM)
	enosys  = retErrno(unix.ENOSYS)
)

func TestBuild_families(t *testing.T) {
	f := build(t, Policy{RestrictFamilies: true, Families: []uint32{unix.AF_UNIX, unix.AF_INET}})

	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM))
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM))
	must.Eq(t, afnosup, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_NETLINK, unix.SOCK_RAW))
	must.Eq(t, afnosup, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_INET6, unix.SOCK_STREAM))
	must.Eq(t, afnosup, run(t, f, nativeArch, unix.SYS_SOCKETPAIR, unix.AF_NETLINK, unix.SOCK_RAW))
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_SOCKETPAIR, unix.AF_UNIX, unix.SOCK_STREAM))

	// other syscalls, namespaces included, are not this policy's business
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_READ))
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_UNSHARE, unix.CLONE_NEWUSER))
}

func TestBuild_familiesNone(t *testing.T) {
	f := build(t, Policy{RestrictFamilies: true, Families: []uint32{}})

	must.Eq(t, afnosup, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM))
	must.Eq(t, afnosup, run(t, f, nativeArch, unix.SYS_SOCKETPAIR, unix.AF_UNIX, unix.SOCK_STREAM))
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_WRITE))
}

func TestBuild_namespaces(t *testing.T) {
	f := build(t, Policy{RestrictNamespaces: true})

	for name, flag := range map[string]uint64{
		"user": unix.CLONE_NEWUSER, "net": unix.CLONE_NEWNET, "mnt": unix.CLONE_NEWNS,
		"pid": unix.CLONE_NEWPID, "ipc": unix.CLONE_NEWIPC, "uts": unix.CLONE_NEWUTS,
		"cgroup": unix.CLONE_NEWCGROUP, "time": unix.CLONE_NEWTIME,
	} {
		must.Eq(t, eperm, run(t, f, nativeArch, unix.SYS_UNSHARE, flag), must.Sprint("unshare", name))
	}
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_UNSHARE, unix.CLONE_FS|unix.CLONE_FILES))

	// a thread (Go runtime, pthreads) and a fork: no namespace flag
	thread := uint64(unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_THREAD | unix.CLONE_SYSVSEM)
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_CLONE, thread))
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_CLONE, uint64(unix.SIGCHLD)))
	// CLONE_NEWTIME's bit is clone's exit signal: SIGCHLD|0x80 is not a namespace
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_CLONE, uint64(unix.SIGCHLD)|unix.CLONE_NEWTIME))
	must.Eq(t, eperm, run(t, f, nativeArch, unix.SYS_CLONE, uint64(unix.SIGCHLD)|unix.CLONE_NEWUSER))
	must.Eq(t, eperm, run(t, f, nativeArch, unix.SYS_CLONE, thread|unix.CLONE_NEWNET))

	must.Eq(t, enosys, run(t, f, nativeArch, unix.SYS_CLONE3))
	must.Eq(t, eperm, run(t, f, nativeArch, unix.SYS_SETNS, 3, 0))

	// sockets are not this policy's business
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_NETLINK, unix.SOCK_RAW))
}

func TestBuild_foreignABI(t *testing.T) {
	f := build(t, Policy{RestrictNamespaces: true})

	must.Eq(t, kill, run(t, f, unix.AUDIT_ARCH_I386, unix.SYS_READ))
	if foreignNrFloor != 0 {
		// x32: the native arch with the x32 bit in the syscall number
		must.Eq(t, kill, run(t, f, nativeArch, foreignNrFloor|unix.SYS_READ))
	}
}

func TestBuild_bothPolicies(t *testing.T) {
	f := build(t, Policy{RestrictFamilies: true, Families: []uint32{unix.AF_INET}, RestrictNamespaces: true})

	must.Eq(t, afnosup, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM))
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM))
	must.Eq(t, eperm, run(t, f, nativeArch, unix.SYS_UNSHARE, unix.CLONE_NEWUSER))
	must.Eq(t, enosys, run(t, f, nativeArch, unix.SYS_CLONE3))
	must.Eq(t, allow, run(t, f, nativeArch, unix.SYS_GETPID))
}

// TestMain runs the probe child for TestInstall when asked to.
func TestMain(m *testing.M) {
	if p := os.Getenv("EXEC2_SECCOMP_PROBE"); p != "" {
		os.Exit(probe(p))
	}
	os.Exit(m.Run())
}

// probe installs the policy (JSON) and reports, one per line, what each
// syscall returned. Every probe is chosen so that the filter's errno differs
// from what the kernel says without it.
func probe(policy string) int {
	var p Policy
	if err := json.Unmarshal([]byte(policy), &p); err != nil {
		fmt.Println("bad policy:", err)
		return 2
	}
	if err := Install(p); err != nil {
		fmt.Println("install:", err)
		return 3
	}
	report := func(name string, err error) {
		if err == nil {
			fmt.Printf("%s=ok\n", name)
			return
		}
		fmt.Printf("%s=%s\n", name, unix.ErrnoName(err.(unix.Errno)))
	}
	sock := func(domain, typ int) error {
		fd, err := unix.Socket(domain, typ, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}
	report("socket_inet", sock(unix.AF_INET, unix.SOCK_STREAM))
	report("socket_unix", sock(unix.AF_UNIX, unix.SOCK_STREAM))
	report("socket_netlink", sock(unix.AF_NETLINK, unix.SOCK_RAW))
	report("socket_packet", sock(unix.AF_PACKET, unix.SOCK_RAW)) // EPERM without the filter (no CAP_NET_RAW)
	report("setns", unix.Setns(-1, 0))                           // EBADF without the filter
	_, _, e := unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)            // EINVAL without the filter
	report("clone3", errOrNil(e))
	report("unshare_none", unix.Unshare(0))
	return 0
}

func errOrNil(e unix.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

func runProbe(t *testing.T, p Policy) map[string]string {
	t.Helper()
	b, err := json.Marshal(p)
	must.NoError(t, err)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "EXEC2_SECCOMP_PROBE="+string(b))
	out, err := cmd.CombinedOutput()
	must.NoError(t, err, must.Sprint(string(out)))
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	return got
}

func TestInstall(t *testing.T) {
	got := runProbe(t, Policy{
		RestrictFamilies:   true,
		Families:           []uint32{unix.AF_UNIX, unix.AF_INET},
		RestrictNamespaces: true,
	})
	must.Eq(t, "ok", got["socket_inet"])
	must.Eq(t, "ok", got["socket_unix"])
	must.Eq(t, "EAFNOSUPPORT", got["socket_netlink"])
	must.Eq(t, "EAFNOSUPPORT", got["socket_packet"])
	must.Eq(t, "EPERM", got["setns"])
	must.Eq(t, "ENOSYS", got["clone3"])
	must.Eq(t, "ok", got["unshare_none"])
}

func TestInstall_inactivePolicyInstallsNothing(t *testing.T) {
	got := runProbe(t, Policy{})
	must.Eq(t, "ok", got["socket_netlink"])
	must.Eq(t, "EBADF", got["setns"])
	must.Eq(t, "EINVAL", got["clone3"])
}
