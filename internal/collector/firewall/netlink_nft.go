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
	"time"

	"golang.org/x/sys/unix"
)

// Official Linux kernel Netlink nftables UAPI constants
// (include/uapi/linux/netfilter/nfnetlink.h and nf_tables.h;
// https://docs.kernel.org/netlink/specs/nftables.html).
// Strictly read-only GET opcodes are defined; mutation opcodes are intentionally omitted.
const (
	nfnlSubsysNFTables = 10

	nftMsgGetTable   = 1
	nftMsgGetChain   = 4
	nftMsgGetRule    = 7
	nftMsgGetSet     = 10
	nftMsgGetSetElem = 13
	nftMsgGetGen     = 16

	nfProtoUnspec = 0
	nfProtoInet   = 1
	nfProtoIPv4   = 2
	nfProtoARP    = 3
	nfProtoNetdev = 5
	nfProtoBridge = 7
	nfProtoIPv6   = 10

	nfDrop   = 0
	nfAccept = 1

	nftBreak    = -1
	nftContinue = -1
	nftReturn   = -2
	nftJump     = -3
	nftGoto     = -4

	// Table attributes
	nftaTableName  = 1
	nftaTableFlags = 2

	// Chain attributes
	nftaChainTable  = 1
	nftaChainName   = 3
	nftaChainHook   = 4
	nftaChainPolicy = 5
	nftaChainType   = 7

	nftaHookHooknum  = 1
	nftaHookPriority = 2

	// Rule attributes
	nftaRuleTable       = 1
	nftaRuleChain       = 2
	nftaRuleHandle      = 3
	nftaRuleExpressions = 4

	nftaListElem = 1
	nftaExprName = 1
	nftaExprData = 2

	// Expression data attributes
	nftaMetaKey = 2

	nftaPayloadBase   = 2
	nftaPayloadOffset = 3
	nftaPayloadLen    = 4

	nftaCtKey = 2

	nftaCmpOp   = 2
	nftaCmpData = 3

	nftaBitwiseMask = 4
	nftaBitwiseXor  = 5

	nftaLookupSet   = 1
	nftaLookupFlags = 4

	nftaImmediateData = 2

	nftaDataValue   = 1
	nftaDataVerdict = 2

	nftaVerdictCode  = 1
	nftaVerdictChain = 2

	// Set attributes
	nftaSetTable    = 1
	nftaSetName     = 2
	nftaSetFlags    = 3
	nftaSetKeyType  = 4
	nftaSetDataType = 6

	// Generation attributes
	nftaGenID = 1

	// Meta keys (enum nft_meta_keys)
	nftMetaL4Proto = 16
	nftMetaIIFName = 6
	nftMetaOIFName = 7
	nftMetaNFProto = 15

	// Payload bases (enum nft_payload_bases)
	nftPayloadNetworkHeader   = 1
	nftPayloadTransportHeader = 2

	// CT keys (enum nft_ct_keys)
	nftCtState = 0

	// Cmp ops (enum nft_cmp_ops)
	nftCmpEq  = 0
	nftCmpNeq = 1
	nftCmpLt  = 2
	nftCmpLte = 3
	nftCmpGt  = 4
	nftCmpGte = 5

	// Set flags
	nftSetMap     = 0x08
	nftSetDynamic = 0x40
	nftSetEval    = 0x80

	// Netlink flags & caps
	nlmFDumpIntr = 0x10
	nlaFNested   = 0x8000
	nlaTypeMask  = 0x3fff

	maxNFTMessages = 16384
	maxNFTBytes    = 16 << 20
	maxNFTTables   = 512
	maxNFTChains   = 2048
	maxNFTRules    = 16384
	maxNFTSets     = 1024
	maxNFTSetElems = 4096
	maxAttrDepth   = 8
	nftGenRetries  = 3
)

// NFTDumper provides read-only live nftables ruleset retrieval.
// Implementations must never expose mutation methods.
type NFTDumper interface {
	DumpNFTables(ctx context.Context) Ruleset
}

// KernelNFTDumper reads live nftables state directly from the Linux kernel
// over AF_NETLINK / NETLINK_NETFILTER with strictly read-only GET messages.
type KernelNFTDumper struct {
	Timeout time.Duration
}

// DumpNFTables performs a generation-checked read-only dump of all nftables
// tables, chains, sets, set elements, and rules in the current network namespace.
func (d KernelNFTDumper) DumpNFTables(ctx context.Context) Ruleset {
	rs := Ruleset{Backend: "nftables"}
	if ctx.Err() != nil {
		rs.Error = ctx.Err().Error()
		return rs
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		classifyNetlinkErr(&rs, err)
		return rs
	}
	defer unix.Close(fd)

	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		classifyNetlinkErr(&rs, err)
		return rs
	}

	seq := uint32(1)
	for attempt := 0; attempt < nftGenRetries; attempt++ {
		if ctx.Err() != nil {
			rs.Error = ctx.Err().Error()
			return rs
		}
		attemptRS, retry := dumpNFTAttempt(ctx, fd, &seq)
		if !retry {
			return attemptRS
		}
		rs = attemptRS
	}
	rs.GenerationChanged = true
	rs.Complete = false
	if rs.Error == "" {
		rs.Error = "nftables ruleset changed concurrently across retry attempts"
	}
	return rs
}

func dumpNFTAttempt(ctx context.Context, fd int, seq *uint32) (Ruleset, bool) {
	rs := Ruleset{Backend: "nftables"}
	totalBytes := 0
	totalMsgs := 0

	// 1. Read generation ID before dump
	genBefore, err := nftGetGen(ctx, fd, seq)
	if err != nil {
		classifyNetlinkErr(&rs, err)
		return rs, false
	}
	rs.Generation = genBefore

	// 2. Dump tables
	tables, intr, trunc, err := nftDumpMessages(ctx, fd, seq, nftMsgGetTable, nil, &totalMsgs, &totalBytes)
	if err != nil {
		classifyNetlinkErr(&rs, err)
		return rs, false
	}
	if intr {
		rs.GenerationChanged = true
		return rs, true
	}
	for _, msg := range tables {
		if len(rs.Tables) >= maxNFTTables {
			trunc = true
			break
		}
		if t, ok := parseNFTTableMsg(msg.family, msg.attrs); ok {
			rs.Tables = append(rs.Tables, t)
		}
	}

	// 3. Dump chains
	chains, intrC, truncC, err := nftDumpMessages(ctx, fd, seq, nftMsgGetChain, nil, &totalMsgs, &totalBytes)
	if err != nil {
		classifyNetlinkErr(&rs, err)
		return rs, false
	}
	if intrC {
		rs.GenerationChanged = true
		return rs, true
	}
	trunc = trunc || truncC
	for _, msg := range chains {
		if len(rs.Chains) >= maxNFTChains {
			trunc = true
			break
		}
		if c, ok := parseNFTChainMsg(msg.family, msg.attrs); ok {
			rs.Chains = append(rs.Chains, c)
		}
	}

	// 4. Dump sets/maps
	sets, intrS, truncS, err := nftDumpMessages(ctx, fd, seq, nftMsgGetSet, nil, &totalMsgs, &totalBytes)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		classifyNetlinkErr(&rs, err)
		return rs, false
	}
	if intrS {
		rs.GenerationChanged = true
		return rs, true
	}
	trunc = trunc || truncS
	for _, msg := range sets {
		if len(rs.Sets) >= maxNFTSets {
			trunc = true
			break
		}
		if s, ok := parseNFTSetMsg(msg.family, msg.attrs); ok {
			rs.Sets = append(rs.Sets, s)
		}
	}

	// 5. Dump rules
	rules, intrR, truncR, err := nftDumpMessages(ctx, fd, seq, nftMsgGetRule, nil, &totalMsgs, &totalBytes)
	if err != nil {
		classifyNetlinkErr(&rs, err)
		return rs, false
	}
	if intrR {
		rs.GenerationChanged = true
		return rs, true
	}
	trunc = trunc || truncR
	hasIptCompat := false
	for _, msg := range rules {
		if len(rs.Rules) >= maxNFTRules {
			trunc = true
			break
		}
		if r, ok := parseNFTRuleMsg(msg.family, msg.attrs); ok {
			if r.IsIptablesCompat {
				hasIptCompat = true
			}
			rs.Rules = append(rs.Rules, r)
		}
	}

	// 6. Verify generation ID did not change mid-dump
	genAfter, err := nftGetGen(ctx, fd, seq)
	if err != nil {
		classifyNetlinkErr(&rs, err)
		return rs, false
	}
	if genBefore != genAfter {
		rs.GenerationChanged = true
		return rs, true
	}

	// Attach rules to chains for downstream policy reasoning
	attachRulesToChains(&rs)
	rs.Present = len(rs.Tables) > 0 || len(rs.Chains) > 0
	if hasIptCompat {
		rs.Backend = "iptables-nft"
	}
	rs.Truncated = trunc
	rs.Complete = !trunc && !rs.GenerationChanged
	return rs, false
}

func attachRulesToChains(rs *Ruleset) {
	idx := make(map[string]int, len(rs.Chains))
	for i := range rs.Chains {
		key := string(rs.Chains[i].Family) + "|" + rs.Chains[i].Table + "|" + rs.Chains[i].Name
		idx[key] = i
	}
	for _, r := range rs.Rules {
		key := string(r.Family) + "|" + r.Table + "|" + r.Chain
		if i, ok := idx[key]; ok {
			rs.Chains[i].Rules = append(rs.Chains[i].Rules, r)
		}
	}
}

type nftRawMsg struct {
	family uint8
	attrs  []byte
}

func nftGetGen(ctx context.Context, fd int, seq *uint32) (uint32, error) {
	*seq++
	req := buildNFTRequest(nftMsgGetGen, unix.NLM_F_REQUEST|unix.NLM_F_ACK, *seq, nfProtoUnspec, nil)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, err
	}
	buf := make([]byte, 16384)
	var genID uint32
	for {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return 0, err
		}
		msgs, err := parseNetlinkFrames(buf[:n])
		if err != nil {
			return 0, err
		}
		for _, m := range msgs {
			if m.typ == unix.NLMSG_ERROR {
				errno := parseNLMsgError(m.payload)
				if errno <= 0 {
					return genID, nil
				}
				return 0, syscall.Errno(errno) // #nosec G115 -- parseNLMsgError returns positive Linux errno
			}
			if m.typ == unix.NLMSG_DONE {
				return genID, nil
			}
			if len(m.payload) >= 4 {
				for _, a := range parseNLAttrs(m.payload[4:], 0) {
					if a.typ == nftaGenID && len(a.data) == 4 {
						genID = binary.BigEndian.Uint32(a.data)
					}
				}
			}
		}
	}
}

func nftDumpMessages(ctx context.Context, fd int, seq *uint32, cmd uint16, attrs []byte, totalMsgs, totalBytes *int) ([]nftRawMsg, bool, bool, error) {
	*seq++
	req := buildNFTRequest(cmd, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, *seq, nfProtoUnspec, attrs)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, false, false, err
	}
	buf := make([]byte, 65536)
	var out []nftRawMsg
	interrupted := false
	truncated := false
	for {
		if ctx.Err() != nil {
			return out, interrupted, true, ctx.Err()
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return out, interrupted, true, err
		}
		*totalBytes += n
		if *totalBytes > maxNFTBytes {
			return out, interrupted, true, nil
		}
		frames, err := parseNetlinkFrames(buf[:n])
		if err != nil {
			return out, interrupted, true, err
		}
		for _, m := range frames {
			if m.flags&nlmFDumpIntr != 0 {
				interrupted = true
			}
			if m.typ == unix.NLMSG_DONE {
				return out, interrupted, truncated, nil
			}
			if m.typ == unix.NLMSG_ERROR {
				errno := parseNLMsgError(m.payload)
				if errno <= 0 {
					continue
				}
				return out, interrupted, truncated, syscall.Errno(errno) // #nosec G115 -- parseNLMsgError returns positive Linux errno
			}
			if m.typ == unix.NLMSG_NOOP {
				continue
			}
			*totalMsgs++
			if *totalMsgs > maxNFTMessages {
				truncated = true
				continue
			}
			if len(m.payload) >= 4 {
				cp := make([]byte, len(m.payload)-4)
				copy(cp, m.payload[4:])
				out = append(out, nftRawMsg{family: m.payload[0], attrs: cp})
			}
		}
	}
}

func buildNFTRequest(cmd, flags uint16, seq uint32, family uint8, attrs []byte) []byte {
	msgLen := 16 + 4 + len(attrs)
	buf := make([]byte, msgLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(msgLen)) // #nosec G115 -- Netlink request message length is small bounded constant + attrs
	binary.LittleEndian.PutUint16(buf[4:6], (nfnlSubsysNFTables<<8)|cmd)
	binary.LittleEndian.PutUint16(buf[6:8], flags)
	binary.LittleEndian.PutUint32(buf[8:12], seq)
	binary.LittleEndian.PutUint32(buf[12:16], 0)
	buf[16] = family
	buf[17] = 0 // NFNETLINK_V0
	binary.BigEndian.PutUint16(buf[18:20], 0)
	copy(buf[20:], attrs)
	return buf
}

type nlFrame struct {
	typ     uint16
	flags   uint16
	seq     uint32
	payload []byte
}

func parseNetlinkFrames(b []byte) ([]nlFrame, error) {
	var out []nlFrame
	off := 0
	for off+16 <= len(b) {
		msgLen := int(binary.LittleEndian.Uint32(b[off : off+4]))
		if msgLen < 16 || off+msgLen > len(b) {
			return nil, fmt.Errorf("malformed netlink frame length %d at offset %d (buf=%d)", msgLen, off, len(b))
		}
		out = append(out, nlFrame{
			typ:     binary.LittleEndian.Uint16(b[off+4 : off+6]),
			flags:   binary.LittleEndian.Uint16(b[off+6 : off+8]),
			seq:     binary.LittleEndian.Uint32(b[off+8 : off+12]),
			payload: b[off+16 : off+msgLen],
		})
		aligned := (msgLen + 3) &^ 3
		if aligned <= 0 || off+aligned > len(b) {
			break
		}
		off += aligned
	}
	return out, nil
}

func parseNLMsgError(payload []byte) int32 {
	if len(payload) < 4 {
		return int32(unix.EINVAL)
	}
	code := int32(binary.LittleEndian.Uint32(payload[0:4])) // #nosec G115 -- Netlink nlmsgerr.error is signed 32-bit two's-complement errno
	if code < 0 {
		return -code
	}
	return code
}

type nlAttr struct {
	typ    uint16
	nested bool
	data   []byte
}

func parseNLAttrs(b []byte, depth int) []nlAttr {
	if depth > maxAttrDepth {
		return nil
	}
	var out []nlAttr
	off := 0
	for off+4 <= len(b) {
		aLen := int(binary.LittleEndian.Uint16(b[off : off+2]))
		rawType := binary.LittleEndian.Uint16(b[off+2 : off+4])
		if aLen < 4 || off+aLen > len(b) {
			break
		}
		out = append(out, nlAttr{
			typ:    rawType & nlaTypeMask,
			nested: rawType&nlaFNested != 0,
			data:   b[off+4 : off+aLen],
		})
		aligned := (aLen + 3) &^ 3
		if aligned <= 0 || off+aligned > len(b) {
			break
		}
		off += aligned
	}
	return out
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func nfFamily(f uint8) Family {
	switch f {
	case nfProtoIPv4:
		return FamilyIP
	case nfProtoIPv6:
		return FamilyIP6
	case nfProtoInet:
		return FamilyInet
	case nfProtoARP:
		return FamilyARP
	case nfProtoBridge:
		return FamilyBridge
	case nfProtoNetdev:
		return FamilyNetdev
	default:
		return FamilyOther
	}
}

func nfHookName(family Family, h uint32) Hook {
	if family == FamilyNetdev {
		if h == 0 {
			return HookIngress
		}
		return HookNone
	}
	switch h {
	case 0:
		return HookPrerouting
	case 1:
		return HookInput
	case 2:
		return HookForward
	case 3:
		return HookOutput
	case 4:
		return HookPostrouting
	default:
		return HookNone
	}
}

func parseNFTTableMsg(family uint8, raw []byte) (Table, bool) {
	var t Table
	t.Family = nfFamily(family)
	for _, a := range parseNLAttrs(raw, 0) {
		switch a.typ {
		case nftaTableName:
			t.Name = cString(a.data)
		case nftaTableFlags:
			if len(a.data) == 4 && binary.BigEndian.Uint32(a.data)&0x1 != 0 {
				t.Dormant = true
			}
		}
	}
	return t, t.Name != ""
}

func parseNFTChainMsg(family uint8, raw []byte) (Chain, bool) {
	c := Chain{Family: nfFamily(family), Policy: PolicyUnknown}
	for _, a := range parseNLAttrs(raw, 0) {
		switch a.typ {
		case nftaChainTable:
			c.Table = cString(a.data)
		case nftaChainName:
			c.Name = cString(a.data)
		case nftaChainType:
			c.Type = cString(a.data)
		case nftaChainPolicy:
			if len(a.data) == 4 {
				switch binary.BigEndian.Uint32(a.data) {
				case nfDrop:
					c.Policy = PolicyDrop
				case nfAccept:
					c.Policy = PolicyAccept
				}
			}
		case nftaChainHook:
			c.IsBase = true
			for _, ha := range parseNLAttrs(a.data, 1) {
				switch ha.typ {
				case nftaHookHooknum:
					if len(ha.data) == 4 {
						c.Hook = nfHookName(c.Family, binary.BigEndian.Uint32(ha.data))
					}
				case nftaHookPriority:
					if len(ha.data) == 4 {
						c.Priority = int32(binary.BigEndian.Uint32(ha.data)) // #nosec G115 -- NFTA_HOOK_PRIORITY is signed 32-bit kernel hook priority
					}
				}
			}
		}
	}
	return c, c.Table != "" && c.Name != ""
}

func parseNFTSetMsg(family uint8, raw []byte) (Set, bool) {
	s := Set{Family: nfFamily(family)}
	for _, a := range parseNLAttrs(raw, 0) {
		switch a.typ {
		case nftaSetTable:
			s.Table = cString(a.data)
		case nftaSetName:
			s.Name = cString(a.data)
		case nftaSetFlags:
			if len(a.data) == 4 {
				fl := binary.BigEndian.Uint32(a.data)
				s.IsMap = fl&nftSetMap != 0
				s.Dynamic = fl&(nftSetDynamic|nftSetEval) != 0
			}
		case nftaSetDataType:
			if len(a.data) == 4 && binary.BigEndian.Uint32(a.data) == 0xffffff00 {
				s.IsVerdict = true
			}
		}
	}
	return s, s.Table != "" && s.Name != ""
}

// regSource tracks the most recent register-loading expression (meta/payload/ct)
// so the immediately following cmp/bitwise/lookup expression can be interpreted accurately.
type regSource struct {
	kind   string // iifname, oifname, l4proto, src_addr, dst_addr, sport, dport, ct_state, nfproto
	addrV6 bool
	mask   []byte
}

func parseNFTRuleMsg(family uint8, raw []byte) (Rule, bool) {
	r := Rule{Family: nfFamily(family), Verdict: VerdictContinue}
	for _, a := range parseNLAttrs(raw, 0) {
		switch a.typ {
		case nftaRuleTable:
			r.Table = cString(a.data)
		case nftaRuleChain:
			r.Chain = cString(a.data)
		case nftaRuleHandle:
			if len(a.data) == 8 {
				r.Handle = binary.BigEndian.Uint64(a.data)
			}
		case nftaRuleExpressions:
			decodeRuleExpressions(a.data, &r)
		}
	}
	return r, r.Table != "" && r.Chain != ""
}

func decodeRuleExpressions(raw []byte, r *Rule) {
	var cur regSource
	for _, elem := range parseNLAttrs(raw, 1) {
		if elem.typ != nftaListElem {
			continue
		}
		var name string
		var data []byte
		for _, ea := range parseNLAttrs(elem.data, 2) {
			switch ea.typ {
			case nftaExprName:
				name = cString(ea.data)
			case nftaExprData:
				data = ea.data
			}
		}
		switch name {
		case "meta":
			cur = decodeMetaExpr(data)
		case "payload":
			cur = decodePayloadExpr(r.Family, data)
		case "ct":
			cur = decodeCTExpr(data)
		case "bitwise":
			for _, ba := range parseNLAttrs(data, 3) {
				if ba.typ == nftaBitwiseMask {
					cur.mask = extractDataValue(ba.data)
				}
			}
		case "cmp":
			if m, ok := decodeCmpExpr(cur, data); ok {
				r.Matches = append(r.Matches, m)
			} else {
				r.HasUnsupportedExpr = true
				r.UnsupportedExprs = append(r.UnsupportedExprs, "cmp:"+cur.kind)
			}
			cur = regSource{}
		case "lookup":
			m := decodeLookupExpr(cur, data)
			r.Matches = append(r.Matches, m)
			cur = regSource{}
		case "immediate":
			decodeImmediateExpr(data, r)
		case "reject":
			r.Verdict = VerdictReject
		case "nat":
			r.IsNAT = true
			r.Verdict = VerdictDNAT
		case "masq":
			r.IsNAT = true
			r.Verdict = VerdictMasquerade
		case "redir":
			r.IsNAT = true
			r.Verdict = VerdictRedirect
		case "counter", "limit", "log", "quota", "byteorder":
			// Non-terminating accounting/rate/logging expressions; safe to record without blocking verdict reasoning
		case "match", "target":
			// iptables-nft compatibility xt_match/xt_target expressions
			r.IsIptablesCompat = true
			r.HasUnsupportedExpr = true
			r.UnsupportedExprs = append(r.UnsupportedExprs, "xt_"+name)
		default:
			if name != "" {
				r.HasUnsupportedExpr = true
				r.UnsupportedExprs = append(r.UnsupportedExprs, name)
			}
		}
	}
}

func decodeMetaExpr(data []byte) regSource {
	for _, a := range parseNLAttrs(data, 3) {
		if a.typ == nftaMetaKey && len(a.data) == 4 {
			switch binary.BigEndian.Uint32(a.data) {
			case nftMetaIIFName:
				return regSource{kind: "iifname"}
			case nftMetaOIFName:
				return regSource{kind: "oifname"}
			case nftMetaL4Proto:
				return regSource{kind: "l4proto"}
			case nftMetaNFProto:
				return regSource{kind: "nfproto"}
			}
		}
	}
	return regSource{kind: "meta_other"}
}

func decodePayloadExpr(family Family, data []byte) regSource {
	var base, off, length uint32
	for _, a := range parseNLAttrs(data, 3) {
		if len(a.data) != 4 {
			continue
		}
		switch a.typ {
		case nftaPayloadBase:
			base = binary.BigEndian.Uint32(a.data)
		case nftaPayloadOffset:
			off = binary.BigEndian.Uint32(a.data)
		case nftaPayloadLen:
			length = binary.BigEndian.Uint32(a.data)
		}
	}
	switch base {
	case nftPayloadNetworkHeader:
		// IPv4: proto@9(1), src@12(4), dst@16(4); IPv6: nexthdr@6(1), src@8(16), dst@24(16)
		if (family == FamilyIP || family == FamilyInet) && off == 9 && length == 1 {
			return regSource{kind: "l4proto"}
		}
		if (family == FamilyIP || family == FamilyInet) && off == 12 && length == 4 {
			return regSource{kind: "src_addr"}
		}
		if (family == FamilyIP || family == FamilyInet) && off == 16 && length == 4 {
			return regSource{kind: "dst_addr"}
		}
		if (family == FamilyIP6 || family == FamilyInet) && off == 6 && length == 1 {
			return regSource{kind: "l4proto"}
		}
		if (family == FamilyIP6 || family == FamilyInet) && off == 8 && length == 16 {
			return regSource{kind: "src_addr", addrV6: true}
		}
		if (family == FamilyIP6 || family == FamilyInet) && off == 24 && length == 16 {
			return regSource{kind: "dst_addr", addrV6: true}
		}
	case nftPayloadTransportHeader:
		if off == 0 && length == 2 {
			return regSource{kind: "sport"}
		}
		if off == 2 && length == 2 {
			return regSource{kind: "dport"}
		}
	}
	return regSource{kind: "payload_other"}
}

func decodeCTExpr(data []byte) regSource {
	for _, a := range parseNLAttrs(data, 3) {
		if a.typ == nftaCtKey && len(a.data) == 4 && binary.BigEndian.Uint32(a.data) == nftCtState {
			return regSource{kind: "ct_state"}
		}
	}
	return regSource{kind: "ct_other"}
}

func decodeCmpExpr(cur regSource, data []byte) (Match, bool) {
	var op uint32
	var val []byte
	for _, a := range parseNLAttrs(data, 3) {
		switch a.typ {
		case nftaCmpOp:
			if len(a.data) == 4 {
				op = binary.BigEndian.Uint32(a.data)
			}
		case nftaCmpData:
			val = extractDataValue(a.data)
		}
	}
	if cur.kind == "" || strings.HasSuffix(cur.kind, "_other") {
		return Match{}, false
	}
	opStr := cmpOpString(op)
	invert := op == nftCmpNeq
	m := Match{Kind: cur.kind, Op: opStr, Invert: invert}

	switch cur.kind {
	case "iifname", "oifname":
		m.Values = []string{cString(val)}
	case "l4proto":
		if len(val) == 1 {
			m.Values = []string{protoName(val[0])}
		}
	case "nfproto":
		if len(val) == 1 {
			m.Values = []string{string(nfFamily(val[0]))}
		}
	case "sport", "dport":
		if len(val) == 2 {
			m.Values = []string{fmt.Sprintf("%d", binary.BigEndian.Uint16(val))}
		}
	case "src_addr", "dst_addr":
		if ipStr := formatAddrWithMask(val, cur.mask); ipStr != "" {
			m.Values = []string{ipStr}
		}
	case "ct_state":
		// When bitwise mask was applied: ct state established,related (mask=0x6, cmp neq 0)
		bits := uint32(0)
		if len(cur.mask) == 4 {
			bits = binary.LittleEndian.Uint32(cur.mask)
		} else if len(val) == 4 {
			bits = binary.LittleEndian.Uint32(val)
		}
		m.Op = "bitmask"
		m.Invert = false
		m.Values = decodeCTStateBits(bits)
	default:
		return Match{}, false
	}
	return m, len(m.Values) > 0
}

func decodeLookupExpr(cur regSource, data []byte) Match {
	setName := ""
	invert := false
	for _, a := range parseNLAttrs(data, 3) {
		switch a.typ {
		case nftaLookupSet:
			setName = cString(a.data)
		case nftaLookupFlags:
			if len(a.data) == 4 && binary.BigEndian.Uint32(a.data)&0x1 != 0 {
				invert = true
			}
		}
	}
	kind := cur.kind
	if kind == "" {
		kind = "set_lookup"
	}
	return Match{Kind: kind, Op: "in_set", Values: []string{"@" + setName}, Invert: invert}
}

func decodeImmediateExpr(data []byte, r *Rule) {
	for _, a := range parseNLAttrs(data, 3) {
		if a.typ != nftaImmediateData {
			continue
		}
		for _, da := range parseNLAttrs(a.data, 4) {
			if da.typ != nftaDataVerdict {
				continue
			}
			for _, va := range parseNLAttrs(da.data, 5) {
				switch va.typ {
				case nftaVerdictCode:
					if len(va.data) == 4 {
						code := int32(binary.BigEndian.Uint32(va.data)) // #nosec G115 -- NFTA_VERDICT_CODE is signed 32-bit nft_verdicts value
						switch code {
						case nfAccept:
							r.Verdict = VerdictAccept
						case nfDrop:
							r.Verdict = VerdictDrop
						case nftJump:
							r.Verdict = VerdictJump
						case nftGoto:
							r.Verdict = VerdictGoto
						case nftReturn:
							r.Verdict = VerdictReturn
						case nftContinue:
							r.Verdict = VerdictContinue
						default:
							r.Verdict = VerdictUnknown
						}
					}
				case nftaVerdictChain:
					r.TargetChain = cString(va.data)
				}
			}
		}
	}
}

func extractDataValue(raw []byte) []byte {
	for _, a := range parseNLAttrs(raw, 4) {
		if a.typ == nftaDataValue {
			return a.data
		}
	}
	return nil
}

func cmpOpString(op uint32) string {
	switch op {
	case nftCmpEq:
		return "eq"
	case nftCmpNeq:
		return "neq"
	case nftCmpLt:
		return "lt"
	case nftCmpLte:
		return "lte"
	case nftCmpGt:
		return "gt"
	case nftCmpGte:
		return "gte"
	default:
		return "unknown"
	}
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	default:
		return fmt.Sprintf("proto/%d", p)
	}
}

func decodeCTStateBits(bits uint32) []string {
	// NF_CT_STATE_*_BIT: INVALID=1, ESTABLISHED=2, RELATED=4, NEW=8, UNTRACKED=64
	var out []string
	if bits&1 != 0 {
		out = append(out, "invalid")
	}
	if bits&2 != 0 {
		out = append(out, "established")
	}
	if bits&4 != 0 {
		out = append(out, "related")
	}
	if bits&8 != 0 {
		out = append(out, "new")
	}
	if bits&64 != 0 {
		out = append(out, "untracked")
	}
	return out
}

func formatAddrWithMask(val, mask []byte) string {
	if len(val) == 4 {
		addr := netip.AddrFrom4([4]byte(val))
		if len(mask) == 4 {
			ones := countMaskBits(mask)
			if ones >= 0 {
				return fmt.Sprintf("%s/%d", addr.String(), ones)
			}
		}
		return addr.String() + "/32"
	}
	if len(val) == 16 {
		addr := netip.AddrFrom16([16]byte(val))
		if len(mask) == 16 {
			ones := countMaskBits(mask)
			if ones >= 0 {
				return fmt.Sprintf("%s/%d", addr.String(), ones)
			}
		}
		return addr.String() + "/128"
	}
	return ""
}

func countMaskBits(mask []byte) int {
	ones := 0
	seenZero := false
	for _, b := range mask {
		for bit := 7; bit >= 0; bit-- {
			if b&(1<<uint(bit)) != 0 {
				if seenZero {
					return -1
				}
				ones++
			} else {
				seenZero = true
			}
		}
	}
	return ones
}

func classifyNetlinkErr(rs *Ruleset, err error) {
	rs.Complete = false
	rs.Error = err.Error()
	switch {
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES), errors.Is(err, os.ErrPermission):
		rs.PermissionDenied = true
	case errors.Is(err, unix.EPROTONOSUPPORT), errors.Is(err, unix.EAFNOSUPPORT), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.ENOENT):
		rs.UnsupportedKernel = true
	}
}
