package store

import "testing"

func TestRegexpFunc(t *testing.T) {
	for _, tc := range []struct {
		pat, val string
		want     bool
	}{
		{`\.xyz$`, "evil.xyz", true}, {`\.xyz$`, "xyz.com", false}, {`^a`, "ba", false},
		{`(?i)EXAMPLE`, "example.com", true}, {`(a+)+$`, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab", false},
	} {
		got, err := Regexp(tc.pat, tc.val)
		if err != nil || got != tc.want {
			t.Errorf("%s ~ %s: %v %v", tc.val, tc.pat, got, err)
		}
	}
	if _, err := Regexp("(", "x"); err == nil {
		t.Error("bad pattern accepted")
	}
}

func TestCIDRFunc(t *testing.T) {
	for _, tc := range []struct {
		ip, pfx string
		want    bool
	}{
		{"10.0.0.5", "10.0.0.0/8", true}, {"11.0.0.5", "10.0.0.0/8", false}, {"fe80::5", "fe80::/10", true},
		{"fe80::5", "10.0.0.0/8", false}, {"::ffff:10.0.0.5", "10.0.0.0/8", true}, {"junk", "10.0.0.0/8", false},
		{"10.0.0.5", "junk", false},
	} {
		if got := CIDR(tc.ip, tc.pfx); got != tc.want {
			t.Errorf("%s in %s: %v", tc.ip, tc.pfx, got)
		}
	}
}
