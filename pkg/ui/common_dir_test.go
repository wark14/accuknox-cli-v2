// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package ui

import "testing"

func TestCommonDir(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"app/web", "app/api"}, "app"},
		{[]string{"app", "app/api"}, "app"},
		{[]string{"a", "b"}, "."},
		{[]string{".", "a"}, "."},
		{[]string{"x/y/z"}, "x/y/z"},
	}
	for _, c := range cases {
		if got := commonDir(c.in); got != c.want {
			t.Errorf("commonDir(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
