//go:build darwin && cgo

package darwin

/*
#cgo LDFLAGS: -framework Security -framework IOKit -framework CoreFoundation -lsqlite3

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <Security/Security.h>
#include <Security/SecTrustSettings.h>
#include <Security/SecStaticCode.h>
#include <Security/SecRequirement.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <libproc.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <unistd.h>

// lasa_read_pref_scalar reads a scalar (bool, number, or <=512-byte string)
// preference value via CoreFoundation CFPreferences domain resolution.
// Returns 1=bool ("true"/"false"), 2=number/string written to out, 0=absent/non-scalar.
static int lasa_read_pref_scalar(const char *domain, const char *key, char *out, size_t outlen) {
	if (!domain || !key || !out || outlen < 8) {
		return 0;
	}
	out[0] = '\0';
	CFStringRef cfDom = CFStringCreateWithCString(kCFAllocatorDefault, domain, kCFStringEncodingUTF8);
	CFStringRef cfKey = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
	if (!cfDom || !cfKey) {
		if (cfDom) CFRelease(cfDom);
		if (cfKey) CFRelease(cfKey);
		return 0;
	}
	CFPropertyListRef val = CFPreferencesCopyAppValue(cfKey, cfDom);
	if (val == NULL) {
		val = CFPreferencesCopyValue(cfKey, cfDom, kCFPreferencesAnyUser, kCFPreferencesCurrentHost);
	}
	if (val == NULL) {
		val = CFPreferencesCopyValue(cfKey, cfDom, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
	}
	CFRelease(cfDom);
	CFRelease(cfKey);
	if (val == NULL) {
		return 0;
	}
	int kind = 0;
	CFTypeID tid = CFGetTypeID(val);
	if (tid == CFBooleanGetTypeID()) {
		if (CFBooleanGetValue((CFBooleanRef)val)) {
			strncpy(out, "true", outlen - 1);
		} else {
			strncpy(out, "false", outlen - 1);
		}
		out[outlen - 1] = '\0';
		kind = 1;
	} else if (tid == CFNumberGetTypeID()) {
		CFNumberRef num = (CFNumberRef)val;
		if (CFNumberIsFloatType(num)) {
			double d = 0;
			if (CFNumberGetValue(num, kCFNumberFloat64Type, &d)) {
				snprintf(out, outlen, "%g", d);
				kind = 2;
			}
		} else {
			long long ll = 0;
			if (CFNumberGetValue(num, kCFNumberSInt64Type, &ll)) {
				snprintf(out, outlen, "%lld", ll);
				kind = 2;
			}
		}
	} else if (tid == CFStringGetTypeID()) {
		if (CFStringGetCString((CFStringRef)val, out, (CFIndex)outlen, kCFStringEncodingUTF8)) {
			kind = 2;
		}
	}
	CFRelease(val);
	return kind;
}

extern int csr_get_active_config(uint32_t *config);

static int lasa_get_csr_config(uint32_t *out) {
	return csr_get_active_config(out);
}

static int lasa_read_chosen_security_mode(int *known, uint32_t *mode) {
	*known = 0;
	*mode = 0;
	io_registry_entry_t entry = IORegistryEntryFromPath(0, "IODeviceTree:/chosen");
	if (entry == IO_OBJECT_NULL) {
		return -1;
	}
	CFTypeRef prop = IORegistryEntryCreateCFProperty(entry, CFSTR("effective-security-mode-ap"), kCFAllocatorDefault, 0);
	if (prop == NULL) {
		prop = IORegistryEntryCreateCFProperty(entry, CFSTR("security-mode"), kCFAllocatorDefault, 0);
	}
	IOObjectRelease(entry);
	if (prop == NULL) {
		return 0;
	}
	if (CFGetTypeID(prop) == CFDataGetTypeID()) {
		CFIndex len = CFDataGetLength((CFDataRef)prop);
		if (len >= 1) {
			const uint8_t *bytes = CFDataGetBytePtr((CFDataRef)prop);
			uint32_t val = 0;
			if (len >= 4) {
				memcpy(&val, bytes, 4);
			} else {
				val = bytes[0];
			}
			*mode = val;
			*known = 1;
		}
	} else if (CFGetTypeID(prop) == CFNumberGetTypeID()) {
		int32_t val = 0;
		if (CFNumberGetValue((CFNumberRef)prop, kCFNumberSInt32Type, &val)) {
			*mode = (uint32_t)val;
			*known = 1;
		}
	}
	CFRelease(prop);
	return 0;
}

static int lasa_read_boot_args(char *buf, size_t buflen, int *observed) {
	*observed = 0;
	if (buflen == 0) {
		return -1;
	}
	buf[0] = '\0';
	io_registry_entry_t entry = IORegistryEntryFromPath(0, "IODeviceTree:/options");
	if (entry == IO_OBJECT_NULL) {
		return -1;
	}
	*observed = 1;
	CFTypeRef prop = IORegistryEntryCreateCFProperty(entry, CFSTR("boot-args"), kCFAllocatorDefault, 0);
	IOObjectRelease(entry);
	if (prop == NULL) {
		return 0;
	}
	if (CFGetTypeID(prop) == CFDataGetTypeID()) {
		CFIndex len = CFDataGetLength((CFDataRef)prop);
		if ((size_t)len >= buflen) {
			len = (CFIndex)(buflen - 1);
		}
		if (len > 0) {
			memcpy(buf, CFDataGetBytePtr((CFDataRef)prop), (size_t)len);
		}
		buf[len] = '\0';
	} else if (CFGetTypeID(prop) == CFStringGetTypeID()) {
		CFStringGetCString((CFStringRef)prop, buf, (CFIndex)buflen, kCFStringEncodingUTF8);
	}
	CFRelease(prop);
	return 0;
}

static int lasa_filevault_data_volumes(int *checked, int *encrypted, int *unencrypted) {
	*checked = 0;
	*encrypted = 0;
	*unencrypted = 0;
	CFMutableDictionaryRef match = IOServiceMatching("AppleAPFSVolume");
	if (match == NULL) {
		return -1;
	}
	io_iterator_t iter = IO_OBJECT_NULL;
	kern_return_t kr = IOServiceGetMatchingServices(0, match, &iter);
	if (kr != KERN_SUCCESS || iter == IO_OBJECT_NULL) {
		return -1;
	}
	io_object_t service = IO_OBJECT_NULL;
	while ((service = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
		CFTypeRef roleRef = IORegistryEntryCreateCFProperty(service, CFSTR("Role"), kCFAllocatorDefault, 0);
		int isData = 0;
		if (roleRef != NULL && CFGetTypeID(roleRef) == CFArrayGetTypeID()) {
			CFIndex count = CFArrayGetCount((CFArrayRef)roleRef);
			for (CFIndex i = 0; i < count; i++) {
				CFTypeRef elem = CFArrayGetValueAtIndex((CFArrayRef)roleRef, i);
				if (elem != NULL && CFGetTypeID(elem) == CFStringGetTypeID()) {
					if (CFStringCompare((CFStringRef)elem, CFSTR("Data"), 0) == kCFCompareEqualTo) {
						isData = 1;
						break;
					}
				}
			}
		}
		if (roleRef != NULL) {
			CFRelease(roleRef);
		}
		if (isData) {
			(*checked)++;
			int enc = 0;
			CFTypeRef encRef = IORegistryEntryCreateCFProperty(service, CFSTR("Encrypted"), kCFAllocatorDefault, 0);
			if (encRef == NULL) {
				encRef = IORegistryEntryCreateCFProperty(service, CFSTR("FileVault"), kCFAllocatorDefault, 0);
			}
			if (encRef != NULL) {
				if (CFGetTypeID(encRef) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)encRef)) {
					enc = 1;
				}
				CFRelease(encRef);
			}
			if (enc) {
				(*encrypted)++;
			} else {
				(*unencrypted)++;
			}
		}
		IOObjectRelease(service);
	}
	IOObjectRelease(iter);
	return 0;
}

static int lasa_verify_app_seal(const char *appPath, int *sealValid, int *notarizationKnown, int *notarized) {
	*sealValid = 0;
	*notarizationKnown = 0;
	*notarized = 0;
	if (appPath == NULL || appPath[0] == '\0') {
		return -1;
	}
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, (const UInt8 *)appPath, (CFIndex)strlen(appPath), true);
	if (url == NULL) {
		return -1;
	}
	SecStaticCodeRef code = NULL;
	OSStatus status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
	CFRelease(url);
	if (status != errSecSuccess || code == NULL) {
		return -1;
	}
	SecCSFlags flags = kSecCSDefaultFlags | kSecCSNoNetworkAccess;
	OSStatus sealStatus = SecStaticCodeCheckValidityWithErrors(code, flags, NULL, NULL);
	if (sealStatus == errSecSuccess) {
		*sealValid = 1;
	}
	SecRequirementRef req = NULL;
	OSStatus reqErr = SecRequirementCreateWithString(CFSTR("notarized"), kSecCSDefaultFlags, &req);
	if (reqErr == errSecSuccess && req != NULL) {
		OSStatus notStatus = SecStaticCodeCheckValidity(code, flags, req);
		CFRelease(req);
		if (notStatus == errSecSuccess) {
			*notarizationKnown = 1;
			*notarized = 1;
		} else if (notStatus == errSecCSReqFailed || notStatus == errSecCSUnsigned) {
			*notarizationKnown = 1;
			*notarized = 0;
		}
	}
	CFRelease(code);
	return 0;
}

typedef struct {
	const uint8_t *der;
	size_t der_len;
	int codesign_override;
	int trust_root;
} lasa_cert_entry;

static int lasa_collect_trust_certs(SecTrustSettingsDomain domain, lasa_cert_entry **out_entries, size_t *out_count) {
	*out_entries = NULL;
	*out_count = 0;
	CFArrayRef certs = NULL;
	OSStatus st = SecTrustSettingsCopyCertificates(domain, &certs);
	if (st == errSecItemNotFound || st == errSecNoTrustSettings) {
		return 0;
	}
	if (st != errSecSuccess || certs == NULL) {
		return -1;
	}
	CFIndex count = CFArrayGetCount(certs);
	if (count <= 0) {
		CFRelease(certs);
		return 0;
	}
	if (count > 1024) {
		count = 1024;
	}
	lasa_cert_entry *arr = (lasa_cert_entry *)calloc((size_t)count, sizeof(lasa_cert_entry));
	if (arr == NULL) {
		CFRelease(certs);
		return -1;
	}
	size_t written = 0;
	for (CFIndex i = 0; i < count; i++) {
		SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(certs, i);
		if (cert == NULL) {
			continue;
		}
		CFDataRef data = SecCertificateCopyData(cert);
		if (data == NULL) {
			continue;
		}
		CFIndex len = CFDataGetLength(data);
		if (len <= 0 || len > 65536) {
			CFRelease(data);
			continue;
		}
		uint8_t *copy = (uint8_t *)malloc((size_t)len);
		if (copy == NULL) {
			CFRelease(data);
			continue;
		}
		memcpy(copy, CFDataGetBytePtr(data), (size_t)len);
		CFRelease(data);

		int trustRoot = 1;
		int csOverride = 0;
		CFArrayRef settings = NULL;
		if (SecTrustSettingsCopyTrustSettings(cert, domain, &settings) == errSecSuccess && settings != NULL) {
			CFIndex sc = CFArrayGetCount(settings);
			if (sc > 0) {
				trustRoot = 0;
				for (CFIndex j = 0; j < sc; j++) {
					CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(settings, j);
					if (d == NULL || CFGetTypeID(d) != CFDictionaryGetTypeID()) {
						continue;
					}
					int res = kSecTrustSettingsResultTrustRoot;
					CFNumberRef resRef = (CFNumberRef)CFDictionaryGetValue(d, kSecTrustSettingsResult);
					if (resRef != NULL && CFGetTypeID(resRef) == CFNumberGetTypeID()) {
						CFNumberGetValue(resRef, kCFNumberIntType, &res);
					}
					if (res == kSecTrustSettingsResultTrustRoot || res == kSecTrustSettingsResultTrustAsRoot) {
						trustRoot = 1;
						SecPolicyRef pol = (SecPolicyRef)CFDictionaryGetValue(d, kSecTrustSettingsPolicy);
						if (pol != NULL) {
							CFDictionaryRef props = SecPolicyCopyProperties(pol);
							if (props != NULL) {
								CFStringRef oid = (CFStringRef)CFDictionaryGetValue(props, kSecPolicyOid);
								if (oid != NULL && CFStringCompare(oid, kSecPolicyAppleCodeSigning, 0) == kCFCompareEqualTo) {
									csOverride = 1;
								}
								CFRelease(props);
							}
						}
					}
				}
			}
			CFRelease(settings);
		}
		arr[written].der = copy;
		arr[written].der_len = (size_t)len;
		arr[written].trust_root = trustRoot;
		arr[written].codesign_override = csOverride;
		written++;
	}
	CFRelease(certs);
	*out_entries = arr;
	*out_count = written;
	return 0;
}

static void lasa_free_trust_certs(lasa_cert_entry *arr, size_t count) {
	if (arr == NULL) {
		return;
	}
	for (size_t i = 0; i < count; i++) {
		free((void *)arr[i].der);
	}
	free(arr);
}

static int lasa_sqlite_count(const char *uri, const char *sql, int *out_count) {
	*out_count = 0;
	sqlite3 *db = NULL;
	int rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL);
	if (rc != SQLITE_OK) {
		if (db != NULL) {
			sqlite3_close(db);
		}
		return rc;
	}
	sqlite3_stmt *stmt = NULL;
	rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
	if (rc != SQLITE_OK) {
		sqlite3_close(db);
		return rc;
	}
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		*out_count = sqlite3_column_int(stmt, 0);
	}
	sqlite3_finalize(stmt);
	sqlite3_close(db);
	return SQLITE_OK;
}

typedef struct {
	int32_t pid;
	uint16_t local_port;
	uint8_t is_tcp;
	uint8_t is_ipv6;
	uint8_t addr[16];
	char name[64];
} lasa_socket_row;

static int lasa_list_listening_sockets(lasa_socket_row *out, int max_out, int *truncated) {
	*truncated = 0;
	if (out == NULL || max_out <= 0) {
		return 0;
	}
	int pid_bytes = proc_listallpids(NULL, 0);
	if (pid_bytes <= 0) {
		return -1;
	}
	int pid_cap = (pid_bytes / (int)sizeof(int)) + 64;
	if (pid_cap > 8192) {
		pid_cap = 8192;
	}
	int *pids = (int *)calloc((size_t)pid_cap, sizeof(int));
	if (pids == NULL) {
		return -1;
	}
	int got_bytes = proc_listallpids(pids, pid_cap * (int)sizeof(int));
	if (got_bytes <= 0) {
		free(pids);
		return -1;
	}
	int npids = got_bytes / (int)sizeof(int);
	int count = 0;
	for (int i = 0; i < npids; i++) {
		int pid = pids[i];
		if (pid <= 0) {
			continue;
		}
		int fd_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
		if (fd_bytes <= 0) {
			continue;
		}
		if (fd_bytes > 1024 * (int)sizeof(struct proc_fdinfo)) {
			fd_bytes = 1024 * (int)sizeof(struct proc_fdinfo);
		}
		struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc((size_t)fd_bytes);
		if (fds == NULL) {
			continue;
		}
		int actual = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, fd_bytes);
		int nfds = actual > 0 ? actual / (int)sizeof(struct proc_fdinfo) : 0;
		char pname[64];
		pname[0] = '\0';
		proc_name(pid, pname, (uint32_t)sizeof(pname));

		for (int j = 0; j < nfds; j++) {
			if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
				continue;
			}
			struct socket_fdinfo si;
			if (proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si)) != (int)sizeof(si)) {
				continue;
			}
			int match = 0;
			int is_tcp = 0;
			struct in_sockinfo *insi = NULL;
			if (si.psi.soi_kind == SOCKINFO_TCP && si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) {
				match = 1;
				is_tcp = 1;
				insi = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
			} else if (si.psi.soi_kind == SOCKINFO_IN && si.psi.soi_protocol == IPPROTO_UDP) {
				insi = &si.psi.soi_proto.pri_in;
				if (ntohs((uint16_t)insi->insi_lport) > 0) {
					match = 1;
				}
			}
			if (!match || insi == NULL) {
				continue;
			}
			if (count >= max_out) {
				*truncated = 1;
				free(fds);
				free(pids);
				return count;
			}
			lasa_socket_row *row = &out[count++];
			memset(row, 0, sizeof(*row));
			row->pid = pid;
			row->is_tcp = (uint8_t)is_tcp;
			row->local_port = ntohs((uint16_t)insi->insi_lport);
			if (insi->insi_vflag & INI_IPV6) {
				row->is_ipv6 = 1;
				memcpy(row->addr, &insi->insi_laddr.ina_6, 16);
			} else {
				row->is_ipv6 = 0;
				memcpy(row->addr, &insi->insi_laddr.ina_46.i46a_addr4, 4);
			}
			memcpy(row->name, pname, sizeof(row->name) - 1);
		}
		free(fds);
	}
	free(pids);
	return count;
}
*/
import "C"

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SIPStatus calls libSystem's csr_get_active_config() directly without subprocesses.
func (h *LiveHost) SIPStatus() (SIPInfo, error) {
	var cfg C.uint32_t
	if rc := C.lasa_get_csr_config(&cfg); rc != 0 {
		return SIPInfo{}, fmt.Errorf("csr_get_active_config failed: %d", int(rc))
	}
	return DecodeSIPConfig(uint32(cfg)), nil
}

// BootSecurity reads Apple Silicon Startup Security Policy and NVRAM boot-args
// from IODeviceTree without spawning bputil or nvram.
func (h *LiveHost) BootSecurity() (BootSecurityInfo, error) {
	var info BootSecurityInfo
	var known C.int
	var mode C.uint32_t
	if C.lasa_read_chosen_security_mode(&known, &mode) == 0 && known != 0 {
		info.PolicyKnown = true
		switch uint32(mode) {
		case 1:
			info.Policy = "full"
		case 2:
			info.Policy = "reduced"
		case 0:
			info.Policy = "permissive"
		default:
			info.Policy = fmt.Sprintf("unknown_%d", uint32(mode))
			info.PolicyKnown = false
		}
	}

	var observed C.int
	var buf [4096]C.char
	if C.lasa_read_boot_args(&buf[0], C.size_t(len(buf)), &observed) == 0 && observed != 0 {
		info.BootArgsObserved = true
		raw := C.GoString(&buf[0])
		info.UnsafeBootArgs = CountUnsafeBootArgs(raw)
	}

	if !info.PolicyKnown && !info.BootArgsObserved {
		return info, ErrNativeUnavailable
	}
	return info, nil
}

// FileVaultStatus inspects AppleAPFSVolume IOKit entries for Data volume encryption.
func (h *LiveHost) FileVaultStatus() (FileVaultInfo, error) {
	var checked, enc, unenc C.int
	if C.lasa_filevault_data_volumes(&checked, &enc, &unenc) != 0 || checked == 0 {
		return FileVaultInfo{}, ErrNativeUnavailable
	}
	enabled := unenc == 0 && enc > 0
	state := "unencrypted"
	if enabled {
		state = "encrypted"
	}
	return FileVaultInfo{
		Enabled:                enabled,
		State:                  state,
		UnencryptedDataVolumes: int(unenc),
		DataVolumesChecked:     int(checked),
	}, nil
}

// PFStatus opens /dev/pf read-only to report permission errors accurately.
// Because public macOS SDKs omit net/pfvar.h, querying DIOCGETSTATUS without
// guessing private struct layouts returns ErrNativeUnavailable once opened.
func (h *LiveHost) PFStatus() (PFInfo, error) {
	fd, err := unix.Open("/dev/pf", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return PFInfo{}, err
	}
	_ = unix.Close(fd)
	return PFInfo{}, ErrNativeUnavailable
}

// ListeningSockets enumerates TCP listening and bound UDP sockets via libproc.
func (h *LiveHost) ListeningSockets(maxEntries int) ([]SocketEntry, bool, error) {
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	if maxEntries > 4096 {
		maxEntries = 4096
	}
	rows := make([]C.lasa_socket_row, maxEntries)
	var truncated C.int
	n := int(C.lasa_list_listening_sockets(&rows[0], C.int(maxEntries), &truncated))
	if n < 0 {
		return nil, false, ErrNativeUnavailable
	}
	out := make([]SocketEntry, 0, n)
	for i := 0; i < n; i++ {
		r := rows[i]
		proto := "udp"
		state := "BOUND"
		if r.is_tcp != 0 {
			proto = "tcp"
			state = "LISTEN"
		}
		var addr string
		if r.is_ipv6 != 0 {
			var b16 [16]byte
			for k := 0; k < 16; k++ {
				b16[k] = byte(r.addr[k])
			}
			addr = netip.AddrFrom16(b16).String()
		} else {
			var b4 [4]byte
			for k := 0; k < 4; k++ {
				b4[k] = byte(r.addr[k])
			}
			addr = netip.AddrFrom4(b4).String()
		}
		out = append(out, SocketEntry{
			Proto:       proto,
			LocalAddr:   addr,
			LocalPort:   uint16(r.local_port),
			State:       state,
			PID:         int32(r.pid),
			ProcessName: C.GoString(&r.name[0]),
		})
	}
	return out, truncated != 0, nil
}

// VerifyAppCodeSeal checks an application bundle's CodeResources seal and
// offline stapled notarization ticket via Security.framework (no network access).
func (h *LiveHost) VerifyAppCodeSeal(appPath string) (CodeSealInfo, error) {
	if IsPrivacyBlockedPath(appPath) {
		return CodeSealInfo{}, ErrPrivacyBlocked
	}
	cPath := C.CString(appPath)
	defer C.free(unsafe.Pointer(cPath))

	var sealValid, notKnown, notarized C.int
	if C.lasa_verify_app_seal(cPath, &sealValid, &notKnown, &notarized) != 0 {
		return CodeSealInfo{}, ErrNativeUnavailable
	}
	return CodeSealInfo{
		SealChecked:       true,
		SealValid:         sealValid != 0,
		NotarizationKnown: notKnown != 0,
		Notarized:         notarized != 0,
	}, nil
}

// TrustStoreAudit inspects public X.509 certificates and trust settings in the
// Admin and User trust domains via Security.framework. It NEVER accesses private
// keys or Keychain secret items.
func (h *LiveHost) TrustStoreAudit() (TrustStoreInfo, error) {
	var audit TrustStoreInfo
	now := time.Now().UTC()

	for _, dom := range []C.SecTrustSettingsDomain{
		C.kSecTrustSettingsDomainAdmin,
		C.kSecTrustSettingsDomainUser,
	} {
		var entries *C.lasa_cert_entry
		var count C.size_t
		if C.lasa_collect_trust_certs(dom, &entries, &count) != 0 {
			continue
		}
		if entries == nil || count == 0 {
			continue
		}
		const (
			maxTrustCerts   = 4096
			maxCertDERBytes = 1 << 20
		)
		if count > maxTrustCerts {
			count = maxTrustCerts
		}
		slice := unsafe.Slice(entries, count)
		for _, e := range slice {
			if e.der == nil || e.der_len == 0 || e.der_len > maxCertDERBytes {
				continue
			}
			der := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(e.der)), e.der_len)...)
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			if e.codesign_override != 0 {
				audit.CodeSignTrustOverrides++
			}
			if e.trust_root == 0 {
				continue
			}
			subject := strings.ToLower(cert.Subject.CommonName + " " + strings.Join(cert.Subject.Organization, " "))
			isApple := strings.Contains(subject, "apple")
			if !isApple {
				audit.UnexpectedCustomRoots++
				if strings.Contains(subject, "proxy") || strings.Contains(subject, "mitm") ||
					strings.Contains(subject, "charles") || strings.Contains(subject, "fiddler") ||
					strings.Contains(subject, "burp") || strings.Contains(subject, "portswigger") {
					audit.UnmanagedMITMRoots++
				}
			}
			if now.After(cert.NotAfter) {
				audit.ExpiredTrusted++
			}
			switch cert.SignatureAlgorithm {
			case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
				audit.WeakSigAlg++
			}
			switch cert.PublicKeyAlgorithm {
			case x509.RSA:
				if pk, ok := cert.PublicKey.(interface{ Size() int }); ok && pk.Size()*8 < 2048 {
					audit.WeakKeySize++
				}
			}
		}
		C.lasa_free_trust_certs(entries, count)
	}
	return audit, nil
}

// InspectGatekeeperDB opens /var/db/SystemPolicy read-only to count override rows.
func (h *LiveHost) InspectGatekeeperDB() (GatekeeperDBInfo, error) {
	const dbPath = "/var/db/SystemPolicy"
	if _, err := os.Stat(dbPath); err != nil {
		return GatekeeperDBInfo{}, err
	}
	uri := C.CString("file:" + dbPath + "?mode=ro&immutable=1")
	defer C.free(unsafe.Pointer(uri))
	sql := C.CString("SELECT COUNT(*) FROM authority WHERE disabled = 0 AND flags != 0 AND type = 1 AND label IS NOT NULL AND label != ''")
	defer C.free(unsafe.Pointer(sql))
	var cnt C.int
	rc := C.lasa_sqlite_count(uri, sql, &cnt)
	if rc != C.SQLITE_OK {
		if rc == C.SQLITE_CANTOPEN || rc == C.SQLITE_PERM || rc == C.SQLITE_AUTH {
			return GatekeeperDBInfo{}, os.ErrPermission
		}
		return GatekeeperDBInfo{}, fmt.Errorf("sqlite SystemPolicy rc=%d", int(rc))
	}
	return GatekeeperDBInfo{Overrides: int(cnt)}, nil
}

// InspectAuthDB opens /var/db/auth.db read-only to count non-Apple login hooks.
func (h *LiveHost) InspectAuthDB() (AuthDBInfo, error) {
	const dbPath = "/var/db/auth.db"
	if _, err := os.Stat(dbPath); err != nil {
		return AuthDBInfo{}, err
	}
	uri := C.CString("file:" + dbPath + "?mode=ro&immutable=1")
	defer C.free(unsafe.Pointer(uri))
	sql := C.CString("SELECT COUNT(*) FROM mechanisms_map WHERE mechanism NOT LIKE 'builtin:%' AND mechanism NOT LIKE 'HomeDirMechanism:%' AND mechanism NOT LIKE 'loginwindow:%' AND mechanism NOT LIKE 'DiskUnlock:%' AND mechanism NOT LIKE 'PKINITMechanism:%' AND mechanism NOT LIKE 'CryptoTokenKit:%'")
	defer C.free(unsafe.Pointer(sql))
	var cnt C.int
	rc := C.lasa_sqlite_count(uri, sql, &cnt)
	if rc != C.SQLITE_OK {
		if rc == C.SQLITE_CANTOPEN || rc == C.SQLITE_PERM || rc == C.SQLITE_AUTH {
			return AuthDBInfo{}, os.ErrPermission
		}
		return AuthDBInfo{}, fmt.Errorf("sqlite auth.db rc=%d", int(rc))
	}
	return AuthDBInfo{UnexpectedHooks: int(cnt)}, nil
}

// InspectTCCDB opens system TCC.db read-only (requires Full Disk Access).
func (h *LiveHost) InspectTCCDB() (TCCAuditInfo, error) {
	const dbPath = "/Library/Application Support/com.apple.TCC/TCC.db"
	if _, err := os.Stat(dbPath); err != nil {
		return TCCAuditInfo{}, err
	}
	query := func(where string) (int, error) {
		uri := C.CString("file:" + dbPath + "?mode=ro&immutable=1")
		defer C.free(unsafe.Pointer(uri))
		sql := C.CString("SELECT COUNT(*) FROM access WHERE auth_value = 2 AND client NOT LIKE 'com.apple.%' AND " + where)
		defer C.free(unsafe.Pointer(sql))
		var cnt C.int
		rc := C.lasa_sqlite_count(uri, sql, &cnt)
		if rc != C.SQLITE_OK {
			if rc == C.SQLITE_CANTOPEN || rc == C.SQLITE_PERM || rc == C.SQLITE_AUTH {
				return 0, os.ErrPermission
			}
			return 0, fmt.Errorf("sqlite TCC.db rc=%d", int(rc))
		}
		return int(cnt), nil
	}
	var out TCCAuditInfo
	var err error
	if out.FDAUntrusted, err = query("service = 'kTCCServiceSystemPolicyAllFiles'"); err != nil {
		return out, err
	}
	if out.AccessibilityUntrusted, err = query("service = 'kTCCServiceAccessibility'"); err != nil {
		return out, err
	}
	if out.InputMonitoringUntrusted, err = query("service = 'kTCCServiceListenEvent'"); err != nil {
		return out, err
	}
	if out.ScreenRecordingUntrusted, err = query("service = 'kTCCServiceScreenCapture'"); err != nil {
		return out, err
	}
	if out.AutomationUntrusted, err = query("service = 'kTCCServiceAppleEvents'"); err != nil {
		return out, err
	}
	if out.AVUntrusted, err = query("service IN ('kTCCServiceCamera', 'kTCCServiceMicrophone')"); err != nil {
		return out, err
	}
	return out, nil
}

// ReadPreference reads an effective scalar macOS preference value using
// CoreFoundation CFPreferences (Managed -> ByHost -> User -> AnyUser).
// Privacy-sensitive domains (Keychain, Mail, Messages, Notes, Cookies) are rejected.
func (h *LiveHost) ReadPreference(domain, key string) (string, bool, error) {
	dom := strings.TrimSpace(domain)
	k := strings.TrimSpace(key)
	if dom == "" || k == "" {
		return "", false, nil
	}
	lower := strings.ToLower(dom)
	for _, blocked := range []string{
		"keychain", "mail", "messages", "ichat", "mobilechat",
		"notes", "reminders", "cookies", "webpasswords", "credentials",
		"addressbook", "contacts", "tcc", "finance", "health",
	} {
		if strings.Contains(lower, blocked) {
			return "", false, ErrPrivacyBlocked
		}
	}
	cDom := C.CString(dom)
	defer C.free(unsafe.Pointer(cDom))
	cKey := C.CString(k)
	defer C.free(unsafe.Pointer(cKey))
	var buf [513]C.char
	rc := C.lasa_read_pref_scalar(cDom, cKey, &buf[0], C.size_t(len(buf)))
	if rc == 0 {
		return "", false, nil
	}
	val := strings.TrimSpace(C.GoString(&buf[0]))
	if val == "" {
		return "", false, nil
	}
	return val, true, nil
}
