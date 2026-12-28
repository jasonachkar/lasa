package windows

import (
	"os/exec"
	"strings"
	"testing"
)

// These compare the native reads with Windows' own tools on the test machine.
func TestAuditSubcategoriesAgreeWithAuditpol(t *testing.T) {
	p := NewNativeProvider()
	got, err := p.AuditSubcategories()
	if err != nil {
		t.Skipf("audit policy needs elevation: %v", err)
	}
	words := []string{"No Auditing", "Success", "Failure", "Success and Failure"}
	for name, guid := range AuditSubcategoryGUIDs {
		out, err := exec.Command("auditpol", "/get", "/subcategory:"+guid, "/r").Output()
		if err != nil {
			t.Skipf("auditpol unavailable: %v", err)
		}
		var line string
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(strings.ToUpper(l), guid) {
				line = strings.TrimSpace(l)
			}
		}
		fields := strings.Split(line, ",")
		if len(fields) < 5 {
			t.Fatalf("%s: unexpected auditpol row %q", name, line)
		}
		if !strings.EqualFold(fields[2], name) && !strings.EqualFold(strings.TrimPrefix(strings.ToLower(fields[2]), "audit "), name) {
			t.Errorf("GUID %s is %q in Windows, not %q", guid, fields[2], name)
		}
		if fields[4] != words[got[name]] {
			t.Errorf("%s: native %q, auditpol %q", name, words[got[name]], fields[4])
		}
	}
}

func TestSystemAccessAgreesWithNetAccounts(t *testing.T) {
	got, err := NewNativeProvider().SystemAccess()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("net", "accounts").Output()
	if err != nil {
		t.Skipf("net accounts unavailable: %v", err)
	}
	for prefix, key := range map[string]string{"Minimum password length": "minimumpasswordlength", "Maximum password age": "maximumpasswordage"} {
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			fields := strings.Fields(line)
			want := fields[len(fields)-1]
			if want == "Unlimited" {
				want = "-1"
			}
			if got[key] != want {
				t.Errorf("%s: native %q, net accounts %q", key, got[key], want)
			}
		}
	}
	if got["enableguestaccount"] == "" || got["newadministratorname"] == "" {
		t.Errorf("built-in accounts not identified: %v", got)
	}
}

func TestPrivilegeRightsListsAdministratorsForDebug(t *testing.T) {
	got, err := NewNativeProvider().PrivilegeRights([]string{"SeDebugPrivilege", "SeTcbPrivilege"})
	if err != nil {
		t.Skipf("LSA policy needs elevation: %v", err)
	}
	if !strings.Contains(got["sedebugprivilege"], "*S-1-5-32-544") {
		t.Errorf("Administrators normally hold SeDebugPrivilege: %v", got)
	}
}
