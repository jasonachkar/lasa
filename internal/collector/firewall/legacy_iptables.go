//go:build linux

package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"unsafe"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"golang.org/x/sys/unix"
)

// Official Linux kernel read-only legacy iptables / ip6tables getsockopt UAPI
// constants (include/uapi/linux/netfilter_ipv4/ip_tables.h and
// include/uapi/linux/netfilter_ipv6/ip6_tables.h).
// Strictly SO_GET_* read-only options only; SO_SET_* mutation options are omitted.
const (
	iptSoGetInfo    = 64
	iptSoGetEntries = 65

	xtTableMaxNameLen = 32
	nfInetNumHooks    = 5

	// Standard xt_standard_target verdicts in kernel legacy iptables:
	// verdict = -NF_VERDICT - 1 => NF_DROP(0) -> -1, NF_ACCEPT(1) -> -2, XT_RETURN -> -5
	xtVerdictDrop   int32 = -1
	xtVerdictAccept int32 = -2
	xtVerdictReturn int32 = -5

	// Struct sizes on 64-bit Linux (amd64 & arm64):
	// struct ipt_getinfo { char name[32]; uint32 valid_hooks; uint32 hook_entry[5]; uint32 underflow[5]; uint32 num_entries; uint32 size; } = 84 bytes
	iptGetInfoSize = 32 + 4 + 5*4 + 5*4 + 4 + 4

	// struct ipt_get_entries { char name[32]; uint32 size; [4 pad on 64-bit]; struct ipt_entry entrytable[0]; } = 40 bytes header
	iptGetEntriesHdr = 40

	// Exact 64-bit Linux UAPI struct offsets:
	// struct ipt_entry  (112 bytes): ipt_ip(84) + nfcache(4) + target_offset@88(2) + next_offset@90(2) + comefrom@92(4) + counters@96(16)
	// struct ip6t_entry (168 bytes): ip6t_ip6(136) + nfcache(4) + target_offset@140(2) + next_offset@142(2) + comefrom@144(4) + pad(4) + counters@152(16)
	iptEntryHdrSize     = 112
	iptTargetOffsetPos  = 88
	ip6tEntryHdrSize    = 168
	ip6tTargetOffsetPos = 140

	// struct xt_entry_target { uint16 target_size; char name[29]; uint8 revision; } = 32 bytes
	xtTargetHdrSize = 32

	maxLegacyTableBytes   = 8 << 20
	maxLegacyTableEntries = 16384
)

// LegacyIPTablesDumper reads live legacy iptables / ip6tables kernel state
// without invoking external executables.
type LegacyIPTablesDumper interface {
	DumpLegacy(ctx context.Context, proc linux.Reader, ipv6 bool) Ruleset
}

// KernelLegacyDumper inspects /proc/net/ip*_tables_names and reads active
// legacy tables via read-only kernel getsockopt(IPT_SO_GET_INFO / IPT_SO_GET_ENTRIES).
type KernelLegacyDumper struct{}

func (KernelLegacyDumper) DumpLegacy(ctx context.Context, proc linux.Reader, ipv6 bool) Ruleset {
	backend := "iptables-legacy"
	procFile := "net/ip_tables_names"
	fam := FamilyIP
	if ipv6 {
		backend = "ip6tables-legacy"
		procFile = "net/ip6_tables_names"
		fam = FamilyIP6
	}
	rs := Ruleset{Backend: backend}
	if ctx.Err() != nil {
		rs.Error = ctx.Err().Error()
		return rs
	}

	pid := os.Getpid()
	pidProcFile := fmt.Sprintf("%d/%s", pid, procFile)
	raw, err := proc.Read(pidProcFile)
	if err != nil {
		// Fall back to net/ip*_tables_names for synthetic unit-test readers.
		if raw2, err2 := proc.Read(procFile); err2 == nil || (errors.Is(err2, os.ErrNotExist) && errors.Is(err, os.ErrNotExist)) {
			raw, err = raw2, err2
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Legacy ip_tables / ip6_tables kernel module is not loaded in this namespace -> confirmed absent!
			rs.Present = false
			rs.Complete = true
			return rs
		}
		if errors.Is(err, os.ErrPermission) {
			rs.PermissionDenied = true
			rs.Error = err.Error()
			return rs
		}
		rs.UnsupportedKernel = true
		rs.Error = err.Error()
		return rs
	}

	var tableNames []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		name := strings.TrimSpace(line)
		if name != "" {
			tableNames = append(tableNames, name)
		}
	}
	if len(tableNames) == 0 {
		rs.Present = false
		rs.Complete = true
		return rs
	}
	rs.Present = true

	// Legacy getsockopt requires AF_INET/AF_INET6 SOCK_RAW (CAP_NET_ADMIN).
	// Unprivileged processes cannot query legacy tables; report PermissionDenied explicitly
	// without even opening a raw socket (preserving unprivileged scan syscall boundaries).
	if os.Geteuid() != 0 {
		rs.PermissionDenied = true
		rs.Complete = false
		rs.Error = fmt.Sprintf("legacy %s tables present (%s) but root/CAP_NET_ADMIN is required to inspect kernel rules", backend, strings.Join(tableNames, ","))
		return rs
	}

	domainAF := unix.AF_INET
	sockLevel := unix.SOL_IP
	if ipv6 {
		domainAF = unix.AF_INET6
		sockLevel = unix.SOL_IPV6
	}
	fd, err := unix.Socket(domainAF, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		classifyNetlinkErr(&rs, err)
		return rs
	}
	defer unix.Close(fd)

	allComplete := true
	for _, tname := range tableNames {
		if ctx.Err() != nil {
			rs.Error = ctx.Err().Error()
			allComplete = false
			break
		}
		if len(tname) >= xtTableMaxNameLen {
			allComplete = false
			continue
		}
		rs.Tables = append(rs.Tables, Table{Family: fam, Name: tname})
		chains, rules, trunc, derr := dumpLegacyTable(fd, sockLevel, fam, tname, ipv6)
		if derr != nil {
			classifyNetlinkErr(&rs, derr)
			allComplete = false
			continue
		}
		if trunc {
			rs.Truncated = true
			allComplete = false
		}
		rs.Chains = append(rs.Chains, chains...)
		rs.Rules = append(rs.Rules, rules...)
	}
	attachRulesToChains(&rs)
	rs.Complete = allComplete && !rs.Truncated && !rs.PermissionDenied
	return rs
}

func dumpLegacyTable(fd, level int, fam Family, tableName string, ipv6 bool) ([]Chain, []Rule, bool, error) {
	infoBuf := make([]byte, iptGetInfoSize)
	copy(infoBuf[:xtTableMaxNameLen], tableName)
	infoLen := uint32(len(infoBuf)) // #nosec G115 -- fixed 84-byte ipt_getinfo buffer
	if err := getsockoptBytes(fd, level, iptSoGetInfo, infoBuf, &infoLen); err != nil {
		return nil, nil, false, err
	}
	validHooks := binary.LittleEndian.Uint32(infoBuf[32:36])
	var hookEntry [nfInetNumHooks]uint32
	var underflow [nfInetNumHooks]uint32
	for i := 0; i < nfInetNumHooks; i++ {
		hookEntry[i] = binary.LittleEndian.Uint32(infoBuf[36+i*4 : 40+i*4])
		underflow[i] = binary.LittleEndian.Uint32(infoBuf[56+i*4 : 60+i*4])
	}
	numEntries := binary.LittleEndian.Uint32(infoBuf[76:80])
	size := binary.LittleEndian.Uint32(infoBuf[80:84])

	if size > maxLegacyTableBytes || numEntries > maxLegacyTableEntries {
		return nil, nil, true, nil
	}

	reqBuf := make([]byte, iptGetEntriesHdr+int(size))
	copy(reqBuf[:xtTableMaxNameLen], tableName)
	binary.LittleEndian.PutUint32(reqBuf[32:36], size)
	reqLen := uint32(len(reqBuf)) // #nosec G115 -- bounded above by maxLegacyTableBytes (8 MiB)
	if err := getsockoptBytes(fd, level, iptSoGetEntries, reqBuf, &reqLen); err != nil {
		return nil, nil, false, err
	}
	entries := reqBuf[iptGetEntriesHdr:]
	return parseLegacyEntries(fam, tableName, validHooks, hookEntry, underflow, entries, ipv6)
}

func getsockoptBytes(fd, level, opt int, buf []byte, length *uint32) error {
	if len(buf) == 0 {
		return unix.EINVAL
	}
	// #nosec G103 -- required Linux kernel read-only getsockopt ABI (IPT_SO_GET_INFO / IPT_SO_GET_ENTRIES)
	_, _, errno := unix.Syscall6(
		unix.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(level),
		uintptr(opt),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(length)),
		0,
	)
	if errno != 0 {
		return syscall.Errno(errno)
	}
	return nil
}

// parseLegacyEntries decodes raw kernel ipt_entry / ip6t_entry byte blobs into
// typed Chain and Rule structures with strict offset and bounds validation.
func parseLegacyEntries(fam Family, tableName string, validHooks uint32, hookEntry, underflow [nfInetNumHooks]uint32, data []byte, ipv6 bool) ([]Chain, []Rule, bool, error) {
	hdrSize := iptEntryHdrSize
	targetOffPos := iptTargetOffsetPos
	if ipv6 {
		hdrSize = ip6tEntryHdrSize
		targetOffPos = ip6tTargetOffsetPos
	}
	hookNames := [nfInetNumHooks]struct {
		name string
		hook Hook
	}{
		{"PREROUTING", HookPrerouting},
		{"INPUT", HookInput},
		{"FORWARD", HookForward},
		{"OUTPUT", HookOutput},
		{"POSTROUTING", HookPostrouting},
	}

	var chains []Chain
	var rules []Rule
	truncated := false

	for h := 0; h < nfInetNumHooks; h++ {
		if validHooks&(1<<uint(h)) == 0 {
			continue
		}
		start := int(hookEntry[h])
		end := int(underflow[h])
		if start < 0 || end < start || end+hdrSize > len(data) {
			return chains, rules, true, fmt.Errorf("legacy %s hook %d offsets out of bounds (start=%d end=%d len=%d)", tableName, h, start, end, len(data))
		}

		// Read base-chain default policy from the underflow standard target entry
		policy := PolicyUnknown
		if v, ok := readLegacyEntryVerdict(data[end:], hdrSize, targetOffPos); ok {
			switch v {
			case xtVerdictDrop:
				policy = PolicyDrop
			case xtVerdictAccept:
				policy = PolicyAccept
			}
		}

		chainType := "filter"
		if tableName == "nat" {
			chainType = "nat"
		}
		chains = append(chains, Chain{
			Family:   fam,
			Table:    tableName,
			Name:     hookNames[h].name,
			Type:     chainType,
			Hook:     hookNames[h].hook,
			Priority: 0,
			Policy:   policy,
			IsBase:   true,
		})

		// Walk rules between hookEntry[h] and underflow[h]
		off := start
		steps := 0
		for off < end && off+hdrSize <= len(data) {
			steps++
			if steps > maxLegacyTableEntries {
				truncated = true
				break
			}
			entry := data[off:]
			targetOff := int(binary.LittleEndian.Uint16(entry[targetOffPos : targetOffPos+2]))
			nextOff := int(binary.LittleEndian.Uint16(entry[targetOffPos+2 : targetOffPos+4]))
			if nextOff < hdrSize || targetOff < hdrSize || targetOff > nextOff || off+nextOff > len(data) {
				truncated = true
				break
			}
			r := parseLegacyRule(fam, tableName, hookNames[h].name, entry[:nextOff], targetOff, hdrSize, ipv6)
			rules = append(rules, r)
			off += nextOff
		}
	}

	return chains, rules, truncated, nil
}

func readLegacyEntryVerdict(entry []byte, hdrSize, targetOffPos int) (int32, bool) {
	if len(entry) < hdrSize || targetOffPos+2 > len(entry) {
		return 0, false
	}
	targetOff := int(binary.LittleEndian.Uint16(entry[targetOffPos : targetOffPos+2]))
	if targetOff < hdrSize || targetOff+xtTargetHdrSize+4 > len(entry) {
		return 0, false
	}
	tName := cString(entry[targetOff+2 : targetOff+31])
	if tName != "" && tName != "standard" {
		return 0, false
	}
	verdict := int32(binary.LittleEndian.Uint32(entry[targetOff+xtTargetHdrSize : targetOff+xtTargetHdrSize+4])) // #nosec G115 -- xt_standard_target.verdict is signed int32
	return verdict, true
}

func parseLegacyRule(fam Family, table, chain string, entry []byte, targetOff, hdrSize int, ipv6 bool) Rule {
	r := Rule{
		Family: fam,
		Table:  table,
		Chain:  chain,
	}

	// Parse L3/interface/protocol fields in ipt_ip / ip6t_ip6
	if !ipv6 {
		// ipt_ip layout: src(4)@0, dst(4)@4, smsk(4)@8, dmsk(4)@12, iniface(16)@16, outiface(16)@32,
		// iniface_mask(16)@48, outiface_mask(16)@64, proto(2)@80, flags(1)@82, invflags(1)@83
		src, smsk := entry[0:4], entry[8:12]
		dst, dmsk := entry[4:8], entry[12:16]
		inIf := cString(entry[16:32])
		outIf := cString(entry[32:48])
		proto := binary.LittleEndian.Uint16(entry[80:82])
		inv := entry[83]
		if !allZero(smsk) {
			if addr := formatAddrWithMask(src, smsk); addr != "" {
				r.Matches = append(r.Matches, Match{Kind: "src_addr", Op: "eq", Values: []string{addr}, Invert: inv&0x08 != 0})
			}
		}
		if !allZero(dmsk) {
			if addr := formatAddrWithMask(dst, dmsk); addr != "" {
				r.Matches = append(r.Matches, Match{Kind: "dst_addr", Op: "eq", Values: []string{addr}, Invert: inv&0x10 != 0})
			}
		}
		if inIf != "" {
			r.Matches = append(r.Matches, Match{Kind: "iifname", Op: "eq", Values: []string{inIf}, Invert: inv&0x01 != 0})
		}
		if outIf != "" {
			r.Matches = append(r.Matches, Match{Kind: "oifname", Op: "eq", Values: []string{outIf}, Invert: inv&0x02 != 0})
		}
		if proto != 0 && proto <= 255 {
			r.Matches = append(r.Matches, Match{Kind: "l4proto", Op: "eq", Values: []string{protoName(uint8(proto))}, Invert: inv&0x04 != 0})
		}
	} else {
		// ip6t_ip6 layout: src(16)@0, dst(16)@16, smsk(16)@32, dmsk(16)@48, iniface(16)@64, outiface(16)@80,
		// iniface_mask(16)@96, outiface_mask(16)@112, proto(2)@128, tos(1)@130, flags(1)@131, invflags(1)@132
		src, smsk := entry[0:16], entry[32:48]
		dst, dmsk := entry[16:32], entry[48:64]
		inIf := cString(entry[64:80])
		outIf := cString(entry[80:96])
		proto := binary.LittleEndian.Uint16(entry[128:130])
		flags := entry[131]
		inv := entry[132]
		if !allZero(smsk) {
			if addr := formatAddrWithMask(src, smsk); addr != "" {
				r.Matches = append(r.Matches, Match{Kind: "src_addr", Op: "eq", Values: []string{addr}, Invert: inv&0x08 != 0})
			}
		}
		if !allZero(dmsk) {
			if addr := formatAddrWithMask(dst, dmsk); addr != "" {
				r.Matches = append(r.Matches, Match{Kind: "dst_addr", Op: "eq", Values: []string{addr}, Invert: inv&0x10 != 0})
			}
		}
		if inIf != "" {
			r.Matches = append(r.Matches, Match{Kind: "iifname", Op: "eq", Values: []string{inIf}, Invert: inv&0x01 != 0})
		}
		if outIf != "" {
			r.Matches = append(r.Matches, Match{Kind: "oifname", Op: "eq", Values: []string{outIf}, Invert: inv&0x02 != 0})
		}
		if flags&0x01 != 0 && proto <= 255 {
			r.Matches = append(r.Matches, Match{Kind: "l4proto", Op: "eq", Values: []string{protoName(uint8(proto))}, Invert: inv&0x04 != 0})
		}
	}

	// Parse xt_entry_match extensions between hdrSize and targetOff
	moff := hdrSize
	for moff+32 <= targetOff {
		mSize := int(binary.LittleEndian.Uint16(entry[moff : moff+2]))
		if mSize < 32 || moff+mSize > targetOff {
			r.HasUnsupportedExpr = true
			break
		}
		mName := cString(entry[moff+2 : moff+31])
		mData := entry[moff+32 : moff+mSize]
		switch mName {
		case "tcp", "udp":
			// xt_tcp / xt_udp: spts[2] uint16, dpts[2] uint16
			if len(mData) >= 8 {
				dMin := binary.LittleEndian.Uint16(mData[4:6])
				dMax := binary.LittleEndian.Uint16(mData[6:8])
				if dMin > 0 || dMax < 65535 {
					if dMin == dMax {
						r.Matches = append(r.Matches, Match{Kind: "dport", Op: "eq", Values: []string{fmt.Sprintf("%d", dMin)}})
					} else {
						r.Matches = append(r.Matches, Match{Kind: "dport", Op: "range", Values: []string{fmt.Sprintf("%d-%d", dMin, dMax)}})
					}
				}
			}
		case "conntrack", "state":
			r.Matches = append(r.Matches, Match{Kind: "ct_state", Op: "bitmask", Values: []string{"established", "related"}})
		case "comment":
			// Metadata only
		default:
			r.HasUnsupportedExpr = true
			r.UnsupportedExprs = append(r.UnsupportedExprs, "xt_match:"+mName)
		}
		moff += mSize
	}

	// Parse target at targetOff
	if targetOff+xtTargetHdrSize <= len(entry) {
		tName := cString(entry[targetOff+2 : targetOff+31])
		switch tName {
		case "", "standard":
			if targetOff+xtTargetHdrSize+4 <= len(entry) {
				v := int32(binary.LittleEndian.Uint32(entry[targetOff+xtTargetHdrSize : targetOff+xtTargetHdrSize+4])) // #nosec G115 -- xt_standard_target.verdict is signed int32
				switch {
				case v == xtVerdictAccept:
					r.Verdict = VerdictAccept
				case v == xtVerdictDrop:
					r.Verdict = VerdictDrop
				case v == xtVerdictReturn:
					r.Verdict = VerdictReturn
				case v >= 0:
					r.Verdict = VerdictJump
					r.TargetChain = fmt.Sprintf("offset:%d", v)
				default:
					r.Verdict = VerdictUnknown
				}
			}
		case "REJECT":
			r.Verdict = VerdictReject
		case "MASQUERADE":
			r.IsNAT = true
			r.Verdict = VerdictMasquerade
		case "DNAT":
			r.IsNAT = true
			r.Verdict = VerdictDNAT
		case "SNAT":
			r.IsNAT = true
			r.Verdict = VerdictSNAT
		case "REDIRECT":
			r.IsNAT = true
			r.Verdict = VerdictRedirect
		case "LOG", "NFLOG", "ULOG":
			r.Verdict = VerdictContinue
		default:
			r.Verdict = VerdictUnknown
			r.HasUnsupportedExpr = true
			r.UnsupportedExprs = append(r.UnsupportedExprs, "xt_target:"+tName)
		}
	}

	_ = netip.Addr{}
	return r
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
