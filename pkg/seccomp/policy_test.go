// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: MPL-2.0

package seccomp

import (
	"testing"

	"github.com/shoenig/test/must"
)

func TestValidateFamilies(t *testing.T) {
	must.NoError(t, ValidateFamilies(nil))
	must.NoError(t, ValidateFamilies([]string{"AF_INET", "af_inet6", "unix"}))
	must.NoError(t, ValidateFamilies([]string{"none"}))

	must.ErrorContains(t, ValidateFamilies([]string{"AF_NOPE"}), `unknown address family "AF_NOPE"`)
	must.ErrorContains(t, ValidateFamilies([]string{"none", "AF_INET"}), "must be the only")
}

func TestMerge(t *testing.T) {
	cases := []struct {
		name         string
		opFam, tFam  []string
		opNS, tNS    bool
		exp          Policy
		errSubstring string
	}{
		{
			name: "nothing restricted",
			exp:  Policy{},
		},
		{
			name:  "operator families apply to every task",
			opFam: []string{"AF_UNIX", "AF_INET6", "AF_INET"},
			exp:   Policy{RestrictFamilies: true, Families: []uint32{1, 2, 10}},
		},
		{
			name: "a task may restrict itself without an operator list",
			tFam: []string{"inet"},
			exp:  Policy{RestrictFamilies: true, Families: []uint32{2}},
		},
		{
			name:  "a task narrows the operator list",
			opFam: []string{"AF_UNIX", "AF_INET", "AF_INET6"},
			tFam:  []string{"AF_UNIX"},
			exp:   Policy{RestrictFamilies: true, Families: []uint32{1}},
		},
		{
			name:  "none allows no family",
			opFam: []string{"AF_UNIX", "AF_INET"},
			tFam:  []string{"none"},
			exp:   Policy{RestrictFamilies: true, Families: []uint32{}},
		},
		{
			name:         "a task cannot widen the operator list",
			opFam:        []string{"AF_UNIX", "AF_INET"},
			tFam:         []string{"AF_INET", "AF_NETLINK"},
			errSubstring: `lists "AF_NETLINK", which the driver's`,
		},
		{
			name:         "a task cannot widen none",
			opFam:        []string{"none"},
			tFam:         []string{"AF_UNIX"},
			errSubstring: `lists "AF_UNIX"`,
		},
		{
			name:  "aliases are the same family",
			opFam: []string{"AF_LOCAL", "AF_ROUTE"},
			tFam:  []string{"AF_UNIX", "AF_NETLINK"},
			exp:   Policy{RestrictFamilies: true, Families: []uint32{1, 16}},
		},
		{
			name: "operator namespaces apply to every task",
			opNS: true,
			exp:  Policy{RestrictNamespaces: true},
		},
		{
			name: "a task may restrict its own namespaces",
			tNS:  true,
			exp:  Policy{RestrictNamespaces: true},
		},
		{
			name:         "an unknown operator family is an error",
			opFam:        []string{"AF_NOPE"},
			errSubstring: "driver restrict_address_families",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Merge(tc.opFam, tc.tFam, tc.opNS, tc.tNS)
			if tc.errSubstring != "" {
				must.ErrorContains(t, err, tc.errSubstring)
				return
			}
			must.NoError(t, err)
			must.Eq(t, tc.exp, p)
			must.Eq(t, tc.exp.RestrictFamilies || tc.exp.RestrictNamespaces, p.Active())
		})
	}
}
