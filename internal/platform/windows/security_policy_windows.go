package windows

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unsafe"

	syswin "golang.org/x/sys/windows"
)

var (
	procNetUserModalsGet                  = modNetapi32.NewProc("NetUserModalsGet")
	procNetUserEnum                       = modNetapi32.NewProc("NetUserEnum")
	procLsaOpenPolicy                     = modAdvapi32.NewProc("LsaOpenPolicy")
	procLsaEnumerateAccountsWithUserRight = modAdvapi32.NewProc("LsaEnumerateAccountsWithUserRight")
	procLsaFreeMemory                     = modAdvapi32.NewProc("LsaFreeMemory")
	procLsaClose                          = modAdvapi32.NewProc("LsaClose")
	procAuditQuerySystemPolicy            = modAdvapi32.NewProc("AuditQuerySystemPolicy")
	procAuditFree                         = modAdvapi32.NewProc("AuditFree")
)

const (
	timeqForever           = 0xFFFFFFFF
	filterNormalAccount    = 0x2
	maxPreferredLength     = 0xFFFFFFFF
	ufAccountDisable       = 0x2
	ridAdministrator       = 500
	ridGuest               = 501
	policyViewLocal        = 0x00000001
	policyLookupNames      = 0x00000800
	statusNoMoreEntries    = 0x8000001A
	statusNoSuchPrivilege  = 0xC0000060
	maxUserRightPrincipals = 4096
)

type userModalsInfo0 struct {
	MinPasswdLen, MaxPasswdAge, MinPasswdAge, ForceLogoff, PasswordHistLen uint32
}

type userModalsInfo3 struct {
	LockoutDuration, LockoutObservationWindow, LockoutThreshold uint32
}

type userInfo20 struct {
	Name, FullName, Comment *uint16
	Flags, UserID           uint32
}

// SystemAccess implements SecurityPolicyProvider.
func (p *NativeProvider) SystemAccess() (map[string]string, error) {
	out := map[string]string{}
	var m0 *userModalsInfo0
	if rc, _, _ := procNetUserModalsGet.Call(0, 0, uintptr(unsafe.Pointer(&m0))); rc != 0 || m0 == nil {
		return nil, fmt.Errorf("NetUserModalsGet level 0: status %d", rc)
	}
	defer func() { _ = syswin.NetApiBufferFree((*byte)(unsafe.Pointer(m0))) }()
	days := func(seconds uint32) string {
		if seconds == timeqForever {
			return "-1"
		}
		return strconv.FormatUint(uint64(seconds/86400), 10)
	}
	out["minimumpasswordlength"] = strconv.FormatUint(uint64(m0.MinPasswdLen), 10)
	out["maximumpasswordage"] = days(m0.MaxPasswdAge)
	out["minimumpasswordage"] = days(m0.MinPasswdAge)
	out["passwordhistorysize"] = strconv.FormatUint(uint64(m0.PasswordHistLen), 10)

	var m3 *userModalsInfo3
	if rc, _, _ := procNetUserModalsGet.Call(0, 3, uintptr(unsafe.Pointer(&m3))); rc == 0 && m3 != nil {
		out["lockoutbadcount"] = strconv.FormatUint(uint64(m3.LockoutThreshold), 10)
		out["lockoutduration"] = strconv.FormatUint(uint64(m3.LockoutDuration/60), 10)
		out["resetlockoutcount"] = strconv.FormatUint(uint64(m3.LockoutObservationWindow/60), 10)
		_ = syswin.NetApiBufferFree((*byte)(unsafe.Pointer(m3)))
	}

	var users *userInfo20
	var read, total, resume uint32
	rc, _, _ := procNetUserEnum.Call(0, 20, filterNormalAccount, uintptr(unsafe.Pointer(&users)),
		maxPreferredLength, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if rc == 0 && users != nil {
		enabled := func(flags uint32) string {
			if flags&ufAccountDisable != 0 {
				return "0"
			}
			return "1"
		}
		for _, u := range unsafe.Slice(users, read) {
			switch u.UserID {
			case ridAdministrator:
				out["newadministratorname"] = syswin.UTF16PtrToString(u.Name)
				out["enableadminaccount"] = enabled(u.Flags)
			case ridGuest:
				out["enableguestaccount"] = enabled(u.Flags)
			}
		}
		_ = syswin.NetApiBufferFree((*byte)(unsafe.Pointer(users)))
	}
	return out, nil
}

type lsaObjectAttributes struct {
	Length                   uint32
	RootDirectory            uintptr
	ObjectName               uintptr
	Attributes               uint32
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

// PrivilegeRights implements SecurityPolicyProvider.
func (p *NativeProvider) PrivilegeRights(rights []string) (map[string]string, error) {
	var attrs lsaObjectAttributes
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var policy uintptr
	if status, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs)),
		policyViewLocal|policyLookupNames, uintptr(unsafe.Pointer(&policy))); status != 0 {
		return nil, fmt.Errorf("LsaOpenPolicy: status %#x", status)
	}
	defer func() { _, _, _ = procLsaClose.Call(policy) }()

	out := map[string]string{}
	for _, right := range rights {
		name, err := syswin.NewNTUnicodeString(right)
		if err != nil {
			return nil, err
		}
		var buffer **syswin.SID
		var count uint32
		status, _, _ := procLsaEnumerateAccountsWithUserRight.Call(policy, uintptr(unsafe.Pointer(name)),
			uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&count)))
		switch status & 0xFFFFFFFF { // NTSTATUS is 32 bits
		case 0:
		case statusNoMoreEntries:
			out[strings.ToLower(right)] = ""
			continue
		case statusNoSuchPrivilege:
			continue
		default:
			return nil, fmt.Errorf("LsaEnumerateAccountsWithUserRight %s: status %#x", right, status)
		}
		if count > maxUserRightPrincipals {
			_, _, _ = procLsaFreeMemory.Call(uintptr(unsafe.Pointer(buffer)))
			return nil, errors.New("user right has too many principals")
		}
		var sids []string
		for _, sid := range unsafe.Slice(buffer, count) {
			sids = append(sids, "*"+sid.String())
		}
		_, _, _ = procLsaFreeMemory.Call(uintptr(unsafe.Pointer(buffer)))
		out[strings.ToLower(right)] = strings.Join(sids, ",")
	}
	return out, nil
}

type auditPolicyInformation struct {
	SubCategory         syswin.GUID
	AuditingInformation uint32
	Category            syswin.GUID
}

// AuditSubcategories implements SecurityPolicyProvider.
func (p *NativeProvider) AuditSubcategories() (map[string]int, error) {
	names := make([]string, 0, len(AuditSubcategoryGUIDs))
	guids := make([]syswin.GUID, 0, len(AuditSubcategoryGUIDs))
	for name, text := range AuditSubcategoryGUIDs {
		guid, err := syswin.GUIDFromString(text)
		if err != nil {
			return nil, err
		}
		names = append(names, name)
		guids = append(guids, guid)
	}
	var info *auditPolicyInformation
	ok, _, callErr := procAuditQuerySystemPolicy.Call(uintptr(unsafe.Pointer(&guids[0])),
		uintptr(len(guids)), uintptr(unsafe.Pointer(&info)))
	if ok&0xFF == 0 || info == nil {
		return nil, fmt.Errorf("AuditQuerySystemPolicy: %w", callErr)
	}
	defer func() { _, _, _ = procAuditFree.Call(uintptr(unsafe.Pointer(info))) }()
	out := map[string]int{}
	for i, entry := range unsafe.Slice(info, len(guids)) {
		// Bit 1 is success and bit 2 is failure; the "none" flag (4) maps to 0.
		out[names[i]] = int(entry.AuditingInformation & 3)
	}
	return out, nil
}

var _ SecurityPolicyProvider = (*NativeProvider)(nil)
