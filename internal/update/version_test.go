package update

import "testing"

func TestParseAndCompareVersion(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want int
	}{
		{"patch_rollover", "0.2.9", "0.2.10", -1},
		{"major_rollover", "0.9.9", "1.0.0", -1},
		{"equal_with_v_prefix", "v0.2.2", "0.2.2", 0},
		{"prerelease_lower_than_release", "0.3.0-rc.1", "0.3.0", -1},
		{"prerelease_ordering", "0.3.0-alpha.2", "0.3.0-alpha.10", -1},
		{"dev_lower_than_release", "0.2.2-dev", "0.2.2", -1},
		{"build_metadata_ignored", "0.2.2+git123", "0.2.2+git456", 0},
		{"distro_rpm_revision", "0.2.2-1", "0.2.2-2", -1},
		{"distro_el9_revision", "0.2.2-1.el9", "0.2.2-2.el9", -1},
		{"distro_apk_revision", "0.2.2-r0", "0.2.2-r1", -1},
		{"epoch_stripped", "0:0.2.2-1", "0.2.2-1", 0},
		{"downgrade_detected", "0.3.0", "0.2.9", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			va, err := ParseVersion(tc.a)
			if err != nil {
				t.Fatalf("ParseVersion(%q): %v", tc.a, err)
			}
			vb, err := ParseVersion(tc.b)
			if err != nil {
				t.Fatalf("ParseVersion(%q): %v", tc.b, err)
			}
			if got := va.Compare(vb); got != tc.want {
				t.Fatalf("Compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestParseVersionInvalid(t *testing.T) {
	bad := []string{
		"",
		"0.2",
		"0.2.3.4",
		"01.2.3",
		"0.02.3",
		"0.2.3-",
		"0.2.3+",
		"abc.def.ghi",
		"0.2.3-rc!1",
		"bad:0.2.3",
		":0.2.3",
	}
	for _, raw := range bad {
		if _, err := ParseVersion(raw); err == nil {
			t.Errorf("ParseVersion(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestParseStableVersionRejectsPrereleaseAndSuffix(t *testing.T) {
	for _, raw := range []string{"0.2.2-rc.1", "0.2.2-dev", "0.2.2-1", "0.2.2+meta"} {
		if _, err := ParseStableVersion(raw); err == nil {
			t.Errorf("ParseStableVersion(%q) unexpectedly accepted non-stable version", raw)
		}
	}
	v, err := ParseStableVersion("1.2.3")
	if err != nil || v.Canonical() != "1.2.3" || v.IsDev() || v.IsPrerelease() {
		t.Fatalf("ParseStableVersion(1.2.3) = %+v, %v", v, err)
	}
}

func FuzzParseVersion(f *testing.F) {
	for _, seed := range []string{"0.2.2", "v1.0.0-rc.1+build", "0:0.2.2-1.el9", "0.2.2-r0", "", "0.2.99999999999999999999999"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		v, err := ParseVersion(raw)
		if err == nil {
			_ = v.Canonical()
			_ = v.IsDev()
			_ = v.Compare(v)
		}
	})
}
