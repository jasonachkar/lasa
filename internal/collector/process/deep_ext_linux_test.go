//go:build linux

package process

import "testing"

func TestIsDeletedExecutablePath(t *testing.T) {
	if !isDeletedExecutablePath("/usr/sbin/sshd (deleted)") {
		t.Fatal("expected kernel-suffixed deleted exe to match")
	}
	for _, ok := range []string{
		"/opt/app(deleted)/bin/server",
		"/home/user/test(deleted).bin",
		"/usr/sbin/sshd",
	} {
		if isDeletedExecutablePath(ok) {
			t.Fatalf("unexpected deleted match for %q", ok)
		}
	}
}

func TestInspectProcMapsAccuracy(t *testing.T) {
	cases := []struct {
		name    string
		maps    string
		wantDel bool
		wantRWX bool
	}{
		{
			name:    "deleted versioned shared library",
			maps:    "7f0000-7f1000 r-xp 00000000 08:01 123 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n",
			wantDel: true,
		},
		{
			name:    "deleted unversioned shared library",
			maps:    "7f0000-7f1000 r-xp 00000000 08:01 123 /opt/lib/libfoo.so (deleted)\n",
			wantDel: true,
		},
		{
			name:    "deleted non-library file containing dot so substring",
			maps:    "7f0000-7f1000 r--p 00000000 08:01 123 /tmp/app.something (deleted)\n",
			wantDel: false,
		},
		{
			name:    "live file under directory containing deleted substring",
			maps:    "7f0000-7f1000 r-xp 00000000 08:01 123 /opt/lib/foo.so(deleted)/bar.dat\n",
			wantDel: false,
		},
		{
			name:    "rwx mapping detected",
			maps:    "7f0000-7f1000 rwxp 00000000 00:00 0 [anon]\n",
			wantRWX: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotDel, gotRWX := inspectProcMaps(tc.maps)
			if gotDel != tc.wantDel || gotRWX != tc.wantRWX {
				t.Fatalf("inspectProcMaps() = (%v, %v), want (%v, %v)", gotDel, gotRWX, tc.wantDel, tc.wantRWX)
			}
		})
	}
}
