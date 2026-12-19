// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

// Package seccomp builds and installs the seccomp filter that restricts what
// a task may do beyond its filesystem (Landlock) and capability sandbox:
// which socket address families it may create, and whether it may create or
// join namespaces. The options mirror systemd's RestrictAddressFamilies= and
// RestrictNamespaces=, including their error codes.
package seccomp

import (
	"fmt"
	"slices"
	"strings"
)

// None is the restrict_address_families value that allows no address family
// at all, as systemd's RestrictAddressFamilies=none.
const None = "none"

// Policy is what the filter enforces. Its zero value restricts nothing and
// installs no filter.
type Policy struct {
	// RestrictFamilies turns address-family filtering on: socket(2) and
	// socketpair(2) succeed only for a family in Families (none at all when
	// Families is empty) and fail with EAFNOSUPPORT otherwise.
	RestrictFamilies bool     `json:"restrict_families,omitempty"`
	Families         []uint32 `json:"families,omitempty"`

	// RestrictNamespaces makes unshare(2) and clone(2) fail with EPERM when
	// asked for a new namespace, setns(2) fail with EPERM, and clone3(2) fail
	// with ENOSYS (its flags cannot be inspected; glibc falls back to clone).
	RestrictNamespaces bool `json:"restrict_namespaces,omitempty"`
}

// Active reports whether the policy restricts anything.
func (p Policy) Active() bool {
	return p.RestrictFamilies || p.RestrictNamespaces
}

// families maps the Linux address family names to their numbers
// (include/linux/socket.h); the numbers are kernel ABI.
var families = map[string]uint32{
	"AF_UNIX":       1,
	"AF_LOCAL":      1,
	"AF_INET":       2,
	"AF_AX25":       3,
	"AF_IPX":        4,
	"AF_APPLETALK":  5,
	"AF_NETROM":     6,
	"AF_BRIDGE":     7,
	"AF_ATMPVC":     8,
	"AF_X25":        9,
	"AF_INET6":      10,
	"AF_ROSE":       11,
	"AF_DECNET":     12,
	"AF_NETBEUI":    13,
	"AF_SECURITY":   14,
	"AF_KEY":        15,
	"AF_NETLINK":    16,
	"AF_ROUTE":      16,
	"AF_PACKET":     17,
	"AF_ASH":        18,
	"AF_ECONET":     19,
	"AF_ATMSVC":     20,
	"AF_RDS":        21,
	"AF_SNA":        22,
	"AF_IRDA":       23,
	"AF_PPPOX":      24,
	"AF_WANPIPE":    25,
	"AF_LLC":        26,
	"AF_IB":         27,
	"AF_MPLS":       28,
	"AF_CAN":        29,
	"AF_TIPC":       30,
	"AF_BLUETOOTH":  31,
	"AF_IUCV":       32,
	"AF_RXRPC":      33,
	"AF_ISDN":       34,
	"AF_PHONET":     35,
	"AF_IEEE802154": 36,
	"AF_CAIF":       37,
	"AF_ALG":        38,
	"AF_NFC":        39,
	"AF_VSOCK":      40,
	"AF_KCM":        41,
	"AF_QIPCRTR":    42,
	"AF_SMC":        43,
	"AF_XDP":        44,
	"AF_MCTP":       45,
}

// normalizeFamily uppercases a family name and adds the AF_ prefix, so
// "AF_INET", "af_inet" and "inet" are the same family.
func normalizeFamily(name string) string {
	n := strings.ToUpper(strings.TrimSpace(name))
	if !strings.HasPrefix(n, "AF_") {
		n = "AF_" + n
	}
	return n
}

// ValidateFamilies checks a restrict_address_families value: known family
// names, or the single value "none".
func ValidateFamilies(names []string) error {
	_, err := parseFamilies(names)
	return err
}

// parseFamilies resolves family names to numbers, sorted and without
// duplicates. "none" must stand alone and yields an empty, non-nil slice.
func parseFamilies(names []string) ([]uint32, error) {
	if len(names) == 1 && strings.EqualFold(strings.TrimSpace(names[0]), None) {
		return []uint32{}, nil
	}
	out := make([]uint32, 0, len(names))
	for _, name := range names {
		if strings.EqualFold(strings.TrimSpace(name), None) {
			return nil, fmt.Errorf("%q must be the only address family listed", None)
		}
		n, ok := families[normalizeFamily(name)]
		if !ok {
			return nil, fmt.Errorf("unknown address family %q", name)
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Merge combines the operator's restrictions (plugin config), which every
// task gets, with a task's own (task config), which may only narrow them:
// a task cannot list an address family the operator's list leaves out, nor
// lift restrict_namespaces.
func Merge(operatorFamilies, taskFamilies []string, operatorNamespaces, taskNamespaces bool) (Policy, error) {
	p := Policy{RestrictNamespaces: operatorNamespaces || taskNamespaces}

	op, err := parseFamilies(operatorFamilies)
	if err != nil {
		return Policy{}, fmt.Errorf("driver restrict_address_families: %w", err)
	}
	task, err := parseFamilies(taskFamilies)
	if err != nil {
		return Policy{}, fmt.Errorf("task restrict_address_families: %w", err)
	}

	switch {
	case len(operatorFamilies) == 0 && len(taskFamilies) == 0:
		// no family restriction
	case len(taskFamilies) == 0:
		p.RestrictFamilies, p.Families = true, op
	case len(operatorFamilies) == 0:
		p.RestrictFamilies, p.Families = true, task
	default:
		for _, name := range taskFamilies {
			f, ok := families[normalizeFamily(name)]
			if ok && !slices.Contains(op, f) {
				return Policy{}, fmt.Errorf("task restrict_address_families lists %q, which the driver's restrict_address_families does not allow", name)
			}
		}
		p.RestrictFamilies, p.Families = true, task
	}
	return p, nil
}
