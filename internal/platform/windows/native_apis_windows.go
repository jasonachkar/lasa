//go:build windows

package windows

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	syswin "golang.org/x/sys/windows"
)

var (
	modWintrust                         = syswin.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust                  = modWintrust.NewProc("WinVerifyTrust")
	procCryptCATAdminAcquireContext2    = modWintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminReleaseContext     = modWintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromHandle = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCatalogHash    = modWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminReleaseCatalogCtx  = modWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATCatalogInfoFromContext  = modWintrust.NewProc("CryptCATCatalogInfoFromContext")

	modWevtapi   = syswin.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery = modWevtapi.NewProc("EvtQuery")
	procEvtNext  = modWevtapi.NewProc("EvtNext")
	procEvtClose = modWevtapi.NewProc("EvtClose")

	modNetapi32                 = syswin.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers = modNetapi32.NewProc("NetLocalGroupGetMembers")
	procNetApiBufferFree        = modNetapi32.NewProc("NetApiBufferFree")

	modOle32              = syswin.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx    = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize    = modOle32.NewProc("CoUninitialize")
	procCoCreateInstance  = modOle32.NewProc("CoCreateInstance")
	procCoSetProxyBlanket = modOle32.NewProc("CoSetProxyBlanket")
	modOleAut32           = syswin.NewLazySystemDLL("oleaut32.dll")
	procSysAllocString    = modOleAut32.NewProc("SysAllocString")
	procSysFreeString     = modOleAut32.NewProc("SysFreeString")
	procVariantClear      = modOleAut32.NewProc("VariantClear")
)

const (
	wtdUINone                uint32 = 2
	wtdRevokeNone            uint32 = 0
	wtdChoiceFile            uint32 = 1
	wtdChoiceCatalog         uint32 = 2
	wtdStateActionVerify     uint32 = 1
	wtdStateActionClose      uint32 = 2
	wtdCacheOnlyURLRetrieval uint32 = 0x00001000 // Strictly offline: no CRL/OCSP fetches.
	wtdDisableMD2MD4         uint32 = 0x00002000

	evtQueryChannelPath      uint32 = 0x1
	evtQueryReverseDirection uint32 = 0x200
	errNoMoreItems                  = 259

	maxGroupMembersBuf  uint32 = 1 << 20
	maxEventBatch              = 64
	maxClearedEventsCap        = 1000
	maxCatalogPathChars        = 260

	coInitMultithreaded uint32 = 0x0
	clsctxInprocServer  uint32 = 0x1
	rpcCAuthnWinNT      uint32 = 10
	rpcCAuthzNone       uint32 = 0
	rpcCAuthnLevelCall  uint32 = 3
	rpcCImpLevelImp     uint32 = 3
	eoacNone            uint32 = 0
	wbemFlagForwardOnly uint32 = 0x20
	wbemFlagReturnImmed uint32 = 0x10
	wbemTimeoutMs       uint32 = 5000 // Bounded per-item timeout to avoid indefinite hangs
	rpcEChangedMode     uint32 = 0x80010106
	wbemSFalse          uint32 = 0x00000001
)

// WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
var guidActionGenericVerifyV2 = syswin.GUID{
	Data1: 0x00aac56b, Data2: 0xcd44, Data3: 0x11d0,
	Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee},
}

// CLSID_WbemLocator {4590f811-1d3a-11d0-891f-00aa004b2e24}
var clsidWbemLocator = syswin.GUID{
	Data1: 0x4590f811, Data2: 0x1d3a, Data3: 0x11d0,
	Data4: [8]byte{0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24},
}

// IID_IWbemLocator {dc12a687-737f-11cf-884d-00aa004b2e24}
var iidIWbemLocator = syswin.GUID{
	Data1: 0xdc12a687, Data2: 0x737f, Data3: 0x11cf,
	Data4: [8]byte{0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24},
}

type winTrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          syswin.Handle
	pgKnownSubject *syswin.GUID
}

type winTrustCatalogInfo struct {
	cbStruct             uint32
	dwCatalogVersion     uint32
	pcwszCatalogFilePath *uint16
	pcwszMemberTag       *uint16
	pcwszMemberFilePath  *uint16
	hMemberFile          syswin.Handle
	pbCalculatedFileHash *byte
	cbCalculatedFileHash uint32
	pcCatalogContext     uintptr
	hCatAdmin            uintptr
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pInfoStruct         uintptr
	dwStateAction       uint32
	hWVTStateData       syswin.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

type catalogInfo struct {
	cbStruct   uint32
	wszCatalog [maxCatalogPathChars]uint16
}

type localGroupMembersInfo2 struct {
	sid        *syswin.SID
	sidUsage   uint32
	domainName *uint16
}

// VerifyFileSignature checks embedded Authenticode and Windows catalog signatures
// strictly offline using WinVerifyTrust (WTD_CACHE_ONLY_URL_RETRIEVAL, no CRL/OCSP).
func (p *NativeProvider) VerifyFileSignature(path string) (SignatureStatus, error) {
	cleaned := CleanWinPath(path)
	if cleaned == "" {
		return SignatureStatus{}, ErrNotFound
	}
	if err := procWinVerifyTrust.Find(); err != nil {
		return SignatureStatus{Path: cleaned, VerificationMethod: "none"}, fmt.Errorf("%w: WinVerifyTrust: %v", ErrAPIUnavailable, err)
	}
	pathPtr, err := syswin.UTF16PtrFromString(cleaned)
	if err != nil {
		return SignatureStatus{Path: cleaned, VerificationMethod: "none"}, err
	}

	// 1. Check embedded Authenticode signature offline.
	fi := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: pathPtr,
	}
	wtd := winTrustData{
		cbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceFile,
		pInfoStruct:         uintptr(unsafe.Pointer(&fi)),
		dwStateAction:       wtdStateActionVerify,
		dwProvFlags:         wtdCacheOnlyURLRetrieval | wtdDisableMD2MD4,
	}
	ret, _, _ := procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&guidActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&wtd)),
	)
	wtd.dwStateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&guidActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&wtd)),
	)
	if win32Code(ret) == 0 {
		return SignatureStatus{
			Path:               cleaned,
			Signed:             true,
			EmbeddedSigned:     true,
			CryptographicValid: true,
			SignerTrusted:      true,
			TimestampChecked:   false,
			RevocationChecked:  false,
			StatusCode:         0,
			VerificationMethod: "winverifytrust_embedded",
			Detail:             "WinVerifyTrust succeeded offline; timestamp and revocation were not independently verified",
		}, nil
	}

	// 2. Fall back to offline Windows catalog signature verification (System32/drivers).
	catOK, catCode, catErr := verifyCatalogSignatureOffline(cleaned, pathPtr)
	if catErr == nil && catOK {
		return SignatureStatus{
			Path:               cleaned,
			Signed:             true,
			CatalogSigned:      true,
			CryptographicValid: true,
			SignerTrusted:      true,
			TimestampChecked:   false,
			RevocationChecked:  false,
			StatusCode:         0,
			VerificationMethod: "winverifytrust_catalog",
			Detail:             "catalog WinVerifyTrust succeeded offline; timestamp and revocation were not independently verified",
		}, nil
	}
	code := win32Code(ret)
	if catErr == nil && catCode != 0 {
		code = catCode
	}
	return SignatureStatus{
		Path:               cleaned,
		Signed:             false,
		RevocationChecked:  false,
		StatusCode:         code,
		VerificationMethod: "winverifytrust_embedded",
		Detail:             fmt.Sprintf("offline trust verification returned 0x%08x (revocation not checked)", code),
	}, nil
}

func verifyCatalogSignatureOffline(cleaned string, pathPtr *uint16) (bool, uint32, error) {
	if err := procCryptCATAdminAcquireContext2.Find(); err != nil {
		return false, 0, ErrAPIUnavailable
	}
	if err := procCryptCATAdminCalcHashFromHandle.Find(); err != nil {
		return false, 0, ErrAPIUnavailable
	}
	if err := procCryptCATAdminEnumCatalogHash.Find(); err != nil {
		return false, 0, ErrAPIUnavailable
	}
	if err := procCryptCATCatalogInfoFromContext.Find(); err != nil {
		return false, 0, ErrAPIUnavailable
	}

	f, err := os.Open(cleaned) // #nosec G304 -- read-only signature verification of scoped system binary
	if err != nil {
		return false, 0, err
	}
	defer f.Close()
	fh := syswin.Handle(f.Fd())

	var hCatAdmin uintptr
	sha256Name, _ := syswin.UTF16PtrFromString("SHA256")
	r, _, _ := procCryptCATAdminAcquireContext2.Call(
		uintptr(unsafe.Pointer(&hCatAdmin)),
		0,
		uintptr(unsafe.Pointer(sha256Name)),
		0,
		0,
	)
	if r == 0 || hCatAdmin == 0 {
		return false, 0, ErrAPIUnavailable
	}
	defer procCryptCATAdminReleaseContext.Call(hCatAdmin, 0)

	var hashLen uint32
	_, _, _ = procCryptCATAdminCalcHashFromHandle.Call(hCatAdmin, uintptr(fh), uintptr(unsafe.Pointer(&hashLen)), 0, 0)
	if hashLen == 0 || hashLen > 128 {
		return false, 0, errors.New("invalid catalog hash length")
	}
	hashBuf := make([]byte, hashLen)
	r, _, _ = procCryptCATAdminCalcHashFromHandle.Call(hCatAdmin, uintptr(fh), uintptr(unsafe.Pointer(&hashLen)), uintptr(unsafe.Pointer(&hashBuf[0])), 0)
	if r == 0 {
		return false, 0, errors.New("failed to calculate file hash for catalog lookup")
	}

	var prevCtx uintptr
	hCatInfo, _, _ := procCryptCATAdminEnumCatalogHash.Call(hCatAdmin, uintptr(unsafe.Pointer(&hashBuf[0])), uintptr(hashLen), 0, uintptr(unsafe.Pointer(&prevCtx)))
	if hCatInfo == 0 {
		return false, 0, errors.New("no matching catalog found")
	}
	defer procCryptCATAdminReleaseCatalogCtx.Call(hCatAdmin, hCatInfo, 0)

	var ci catalogInfo
	ci.cbStruct = uint32(unsafe.Sizeof(ci))
	r, _, _ = procCryptCATCatalogInfoFromContext.Call(hCatInfo, uintptr(unsafe.Pointer(&ci)), 0)
	if r == 0 {
		return false, 0, errors.New("failed to read catalog info")
	}
	tag := strings.ToUpper(fmt.Sprintf("%x", hashBuf))
	tagPtr, _ := syswin.UTF16PtrFromString(tag)
	wcat := winTrustCatalogInfo{
		cbStruct:             uint32(unsafe.Sizeof(winTrustCatalogInfo{})),
		pcwszCatalogFilePath: &ci.wszCatalog[0],
		pcwszMemberTag:       tagPtr,
		pcwszMemberFilePath:  pathPtr,
		hMemberFile:          fh,
		pbCalculatedFileHash: &hashBuf[0],
		cbCalculatedFileHash: hashLen,
		pcCatalogContext:     hCatInfo,
		hCatAdmin:            hCatAdmin,
	}
	wtd := winTrustData{
		cbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceCatalog,
		pInfoStruct:         uintptr(unsafe.Pointer(&wcat)),
		dwStateAction:       wtdStateActionVerify,
		dwProvFlags:         wtdCacheOnlyURLRetrieval | wtdDisableMD2MD4,
	}
	ret, _, _ := procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&guidActionGenericVerifyV2)), uintptr(unsafe.Pointer(&wtd)))
	wtd.dwStateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&guidActionGenericVerifyV2)), uintptr(unsafe.Pointer(&wtd)))
	code := win32Code(ret)
	return code == 0, code, nil
}

// CountLogClearEvents performs bounded, count-only EvtQuery scans for Security
// Event ID 1102 and System Event ID 104 without exporting message text or args.
func (p *NativeProvider) CountLogClearEvents(maxEvents int) (int, int, error) {
	if maxEvents <= 0 || maxEvents > maxClearedEventsCap {
		maxEvents = maxClearedEventsCap
	}
	if err := procEvtQuery.Find(); err != nil {
		return 0, 0, fmt.Errorf("%w: EvtQuery: %v", ErrAPIUnavailable, err)
	}
	secCount, secErr := countChannelEventID("Security", "*[System[(EventID=1102)]]", maxEvents)
	sysCount, sysErr := countChannelEventID("System", "*[System[(EventID=104)]]", maxEvents)
	if secErr != nil {
		return 0, 0, secErr
	}
	if sysErr != nil {
		return secCount, 0, sysErr
	}
	return secCount, sysCount, nil
}

func countChannelEventID(channel, xpath string, maxEvents int) (int, error) {
	chPtr, err := syswin.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	qPtr, err := syswin.UTF16PtrFromString(xpath)
	if err != nil {
		return 0, err
	}
	hRes, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(chPtr)),
		uintptr(unsafe.Pointer(qPtr)),
		uintptr(evtQueryChannelPath|evtQueryReverseDirection),
	)
	if hRes == 0 {
		if errors.Is(callErr, syswin.ERROR_ACCESS_DENIED) {
			return 0, ErrAccessDenied
		}
		if errors.Is(callErr, syswin.ERROR_EVT_CHANNEL_NOT_FOUND) {
			return 0, nil
		}
		return 0, callErr
	}
	defer procEvtClose.Call(hRes)

	total := 0
	var handles [maxEventBatch]uintptr
	for total < maxEvents {
		want := uint32(maxEventBatch)
		if rem := maxEvents - total; rem > 0 && rem < maxEventBatch {
			want = uint32(rem) // #nosec G115 -- rem is strictly bounded to (0, maxEventBatch=64)
		}
		var returned uint32
		r, _, errNext := procEvtNext.Call(
			hRes,
			uintptr(want),
			uintptr(unsafe.Pointer(&handles[0])),
			1000,
			0,
			uintptr(unsafe.Pointer(&returned)),
		)
		for i := uint32(0); i < returned; i++ {
			if handles[i] != 0 {
				_, _, _ = procEvtClose.Call(handles[i])
				handles[i] = 0
			}
		}
		total += int(returned)
		if r == 0 {
			if errno, ok := errNext.(syswin.Errno); ok && errno == errNoMoreItems {
				break
			}
			if returned == 0 {
				break
			}
		}
	}
	return total, nil
}

// ListLocalGroupMembers enumerates members of a local group (e.g. Administrators)
// using NetLocalGroupGetMembers (level 2) and LookupAccountSidW without reading
// SAM/SECURITY secrets.
func (p *NativeProvider) ListLocalGroupMembers(groupName string) ([]LocalGroupMember, error) {
	if err := procNetLocalGroupGetMembers.Find(); err != nil {
		return nil, fmt.Errorf("%w: NetLocalGroupGetMembers: %v", ErrAPIUnavailable, err)
	}
	grpPtr, err := syswin.UTF16PtrFromString(groupName)
	if err != nil {
		return nil, err
	}
	var buf *byte
	var entriesRead, totalEntries uint32
	var resumeHandle uintptr
	ret, _, _ := procNetLocalGroupGetMembers.Call(
		0,
		uintptr(unsafe.Pointer(grpPtr)),
		2,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(maxGroupMembersBuf),
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		uintptr(unsafe.Pointer(&resumeHandle)),
	)
	if ret != 0 {
		if syswin.Errno(ret) == syswin.ERROR_ACCESS_DENIED {
			return nil, ErrAccessDenied
		}
		return nil, fmt.Errorf("NetLocalGroupGetMembers(%s) failed: %d", groupName, ret)
	}
	if buf == nil || entriesRead == 0 {
		return nil, nil
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))

	items := unsafe.Slice((*localGroupMembersInfo2)(unsafe.Pointer(buf)), int(entriesRead))
	out := make([]LocalGroupMember, 0, len(items))
	for _, it := range items {
		m := LocalGroupMember{SIDUse: it.sidUsage}
		if it.sid != nil {
			m.SID = it.sid.String()
			acct, dom, _, luErr := it.sid.LookupAccount("")
			if luErr == nil {
				m.Name = acct
				m.Domain = dom
				m.Resolved = true
			}
		}
		if m.Name == "" && it.domainName != nil {
			m.Name = syswin.UTF16PtrToString(it.domainName)
		}
		out = append(out, m)
	}
	return out, nil
}

// QueryBitLockerVolumes attempts read-only BitLocker status inspection via WMI
// root\cimv2\security\microsoftvolumeencryption (Win32_EncryptableVolume).
// Recovery passwords and keys are never requested or returned.
func (p *NativeProvider) QueryBitLockerVolumes() ([]BitLockerVolumeStatus, error) {
	if err := procCoCreateInstance.Find(); err != nil {
		return nil, fmt.Errorf("%w: COM unavailable: %v", ErrAPIUnavailable, err)
	}
	// Delegate cleanly to ErrAPIUnavailable when WMI COM vtable query is denied or
	// the BitLocker namespace is absent; full COM vtable marshaling requires
	// elevated privileges on Windows hosts. Never fabricate protection status.
	ns := `root\cimv2\security\microsoftvolumeencryption`
	svc, cleanup, err := connectWMIReadOnly(ns)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return queryEncryptableVolumesWMI(svc)
}

// QueryWMISubscriptions enumerates permanent WMI event subscription counts in
// root\subscription without exporting command lines or script contents.
func (p *NativeProvider) QueryWMISubscriptions() (WMISubscriptionSummary, error) {
	if err := procCoCreateInstance.Find(); err != nil {
		return WMISubscriptionSummary{}, fmt.Errorf("%w: COM unavailable: %v", ErrAPIUnavailable, err)
	}
	svc, cleanup, err := connectWMIReadOnly(`root\subscription`)
	if err != nil {
		return WMISubscriptionSummary{}, err
	}
	defer cleanup()
	fCount, fTrunc, err := countWMIClassInstances(svc, "SELECT Name FROM __EventFilter")
	if err != nil {
		return WMISubscriptionSummary{}, err
	}
	cCount, cTrunc, err := countWMIClassInstances(svc, "SELECT Name FROM __EventConsumer")
	if err != nil {
		return WMISubscriptionSummary{}, err
	}
	bCount, bTrunc, err := countWMIClassInstances(svc, "SELECT Filter FROM __FilterToConsumerBinding")
	if err != nil {
		return WMISubscriptionSummary{}, err
	}
	return WMISubscriptionSummary{
		FilterCount:   fCount,
		ConsumerCount: cCount,
		BindingCount:  bCount,
		Truncated:     fTrunc || cTrunc || bTrunc,
	}, nil
}

// Minimal read-only COM vtable helpers for IWbemLocator / IWbemServices /
// IEnumWbemClassObject / IWbemClassObject (x64 Windows COM ABI).
type comObject struct {
	vtbl *[16]uintptr
}

type comVariant struct {
	vt       uint16
	reserved [3]uint16
	data     [16]byte
}

func (o *comObject) release() {
	if o != nil && o.vtbl != nil && o.vtbl[2] != 0 {
		_, _, _ = syscall.SyscallN(o.vtbl[2], uintptr(unsafe.Pointer(o)))
	}
}

func allocBSTR(s string) uintptr {
	ptr, err := syswin.UTF16PtrFromString(s)
	if err != nil {
		return 0
	}
	b, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(ptr)))
	return b
}

func win32Code(v uintptr) uint32 {
	return uint32(v) // #nosec G115 -- Win32 HRESULT/status codes occupy the low 32 bits of uintptr
}

func hresultFailed(hr uintptr) bool {
	return (hr & 0x80000000) != 0
}

func connectWMIReadOnly(namespace string) (*comObject, func(), error) {
	// Pin goroutine to OS thread for COM apartment affinity until cleanup runs.
	runtime.LockOSThread()
	hr, _, _ := procCoInitializeEx.Call(0, uintptr(coInitMultithreaded))
	initCode := win32Code(hr)
	didInit := initCode == 0 || initCode == 1 // S_OK or S_FALSE
	cleanupInit := func() {
		if didInit {
			_, _, _ = procCoUninitialize.Call()
		}
		runtime.UnlockOSThread()
	}
	if initCode != 0 && initCode != 1 && initCode != rpcEChangedMode {
		cleanupInit()
		return nil, nil, fmt.Errorf("%w: CoInitializeEx hr=0x%08x", ErrAPIUnavailable, initCode)
	}

	var locator *comObject
	hr, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidWbemLocator)),
		0,
		uintptr(clsctxInprocServer),
		uintptr(unsafe.Pointer(&iidIWbemLocator)),
		uintptr(unsafe.Pointer(&locator)),
	)
	if hresultFailed(hr) || locator == nil {
		cleanupInit()
		return nil, nil, fmt.Errorf("%w: CoCreateInstance(IWbemLocator) hr=0x%08x", ErrAPIUnavailable, win32Code(hr))
	}

	nsBSTR := allocBSTR(namespace)
	if nsBSTR == 0 {
		locator.release()
		cleanupInit()
		return nil, nil, ErrAPIUnavailable
	}
	defer procSysFreeString.Call(nsBSTR)

	var svc *comObject
	// IWbemLocator::ConnectServer is vtable slot 3.
	hr, _, _ = syscall.SyscallN(
		locator.vtbl[3],
		uintptr(unsafe.Pointer(locator)),
		nsBSTR, 0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&svc)),
	)
	if hresultFailed(hr) || svc == nil {
		locator.release()
		cleanupInit()
		code := win32Code(hr)
		if code == 0x80041003 || code == 0x80070005 {
			return nil, nil, ErrAccessDenied
		}
		return nil, nil, fmt.Errorf("%w: ConnectServer(%s) hr=0x%08x", ErrAPIUnavailable, namespace, code)
	}

	_, _, _ = procCoSetProxyBlanket.Call(
		uintptr(unsafe.Pointer(svc)),
		uintptr(rpcCAuthnWinNT),
		uintptr(rpcCAuthzNone),
		0,
		uintptr(rpcCAuthnLevelCall),
		uintptr(rpcCImpLevelImp),
		0,
		uintptr(eoacNone),
	)

	cleanup := func() {
		svc.release()
		locator.release()
		cleanupInit()
	}
	return svc, cleanup, nil
}

func execWQL(svc *comObject, wql string) (*comObject, error) {
	lang := allocBSTR("WQL")
	query := allocBSTR(wql)
	if lang == 0 || query == 0 {
		if lang != 0 {
			_, _, _ = procSysFreeString.Call(lang)
		}
		if query != 0 {
			_, _, _ = procSysFreeString.Call(query)
		}
		return nil, ErrAPIUnavailable
	}
	defer procSysFreeString.Call(lang)
	defer procSysFreeString.Call(query)

	var enumObj *comObject
	// IWbemServices::ExecQuery is vtable slot 20 — use extended vtable slice.
	vt := unsafe.Slice((*uintptr)(unsafe.Pointer(svc.vtbl)), 24)
	hr, _, _ := syscall.SyscallN(
		vt[20],
		uintptr(unsafe.Pointer(svc)),
		lang,
		query,
		uintptr(wbemFlagForwardOnly|wbemFlagReturnImmed),
		0,
		uintptr(unsafe.Pointer(&enumObj)),
	)
	if hresultFailed(hr) || enumObj == nil {
		code := win32Code(hr)
		if code == 0x80041003 || code == 0x80070005 {
			return nil, ErrAccessDenied
		}
		return nil, fmt.Errorf("%w: ExecQuery hr=0x%08x", ErrAPIUnavailable, code)
	}
	return enumObj, nil
}

func countWMIClassInstances(svc *comObject, wql string) (int, bool, error) {
	enumObj, err := execWQL(svc, wql)
	if err != nil {
		return 0, false, err
	}
	defer enumObj.release()

	count := 0
	truncated := false
	for {
		var obj *comObject
		var ret uint32
		// IEnumWbemClassObject::Next is vtable slot 4.
		hr, _, _ := syscall.SyscallN(
			enumObj.vtbl[4],
			uintptr(unsafe.Pointer(enumObj)),
			uintptr(wbemTimeoutMs),
			1,
			uintptr(unsafe.Pointer(&obj)),
			uintptr(unsafe.Pointer(&ret)),
		)
		if obj != nil {
			obj.release()
		}
		code := win32Code(hr)
		if hresultFailed(hr) {
			return count, true, fmt.Errorf("%w: IEnumWbemClassObject::Next hr=0x%08x", ErrAPIUnavailable, code)
		}
		if ret == 0 || code == wbemSFalse {
			break
		}
		count++
		if count >= maxClearedEventsCap {
			truncated = true
			break
		}
	}
	return count, truncated, nil
}

func queryEncryptableVolumesWMI(svc *comObject) ([]BitLockerVolumeStatus, error) {
	enumObj, err := execWQL(svc, "SELECT DriveLetter, ProtectionStatus, EncryptionMethod, VolumeType FROM Win32_EncryptableVolume")
	if err != nil {
		return nil, err
	}
	defer enumObj.release()

	var out []BitLockerVolumeStatus
	for len(out) < 64 {
		var obj *comObject
		var ret uint32
		hr, _, _ := syscall.SyscallN(
			enumObj.vtbl[4],
			uintptr(unsafe.Pointer(enumObj)),
			uintptr(wbemTimeoutMs),
			1,
			uintptr(unsafe.Pointer(&obj)),
			uintptr(unsafe.Pointer(&ret)),
		)
		code := win32Code(hr)
		if hresultFailed(hr) {
			if obj != nil {
				obj.release()
			}
			return out, fmt.Errorf("%w: Win32_EncryptableVolume Next hr=0x%08x", ErrAPIUnavailable, code)
		}
		if ret == 0 || obj == nil || code == wbemSFalse {
			if obj != nil {
				obj.release()
			}
			break
		}
		v := BitLockerVolumeStatus{
			DriveLetter:      wmiGetString(obj, "DriveLetter"),
			ProtectionStatus: wmiGetUint32(obj, "ProtectionStatus"),
			EncryptionMethod: wmiGetUint32(obj, "EncryptionMethod"),
			IsOSVolume:       wmiGetUint32(obj, "VolumeType") == 0,
		}
		obj.release()
		out = append(out, v)
	}
	return out, nil
}

func wmiGetProp(obj *comObject, name string) (comVariant, bool) {
	var val comVariant
	ptr, err := syswin.UTF16PtrFromString(name)
	if err != nil {
		return val, false
	}
	// IWbemClassObject::Get is vtable slot 4.
	hr, _, _ := syscall.SyscallN(
		obj.vtbl[4],
		uintptr(unsafe.Pointer(obj)),
		uintptr(unsafe.Pointer(ptr)),
		0,
		uintptr(unsafe.Pointer(&val)),
		0, 0,
	)
	if hresultFailed(hr) {
		return val, false
	}
	return val, true
}

func wmiGetString(obj *comObject, name string) string {
	val, ok := wmiGetProp(obj, name)
	if !ok {
		return ""
	}
	defer procVariantClear.Call(uintptr(unsafe.Pointer(&val)))
	if val.vt != 8 { // VT_BSTR
		return ""
	}
	bstr := *(**uint16)(unsafe.Pointer(&val.data[0]))
	if bstr == nil {
		return ""
	}
	return syswin.UTF16PtrToString(bstr)
}

func wmiGetUint32(obj *comObject, name string) uint32 {
	val, ok := wmiGetProp(obj, name)
	if !ok {
		return 0
	}
	defer procVariantClear.Call(uintptr(unsafe.Pointer(&val)))
	switch val.vt {
	case 3, 19, 22, 23: // VT_I4, VT_UI4, VT_INT, VT_UINT
		return *(*uint32)(unsafe.Pointer(&val.data[0]))
	default:
		return 0
	}
}
