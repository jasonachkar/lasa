//go:build linux

package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"golang.org/x/sys/unix"
)

type richMemReader struct {
	files   map[string]string
	links   map[string]string
	denied  map[string]bool
	ioErr   map[string]error
	dirList map[string][]string
}

func (m richMemReader) Read(p string) ([]byte, error) {
	if m.denied != nil && m.denied[p] {
		return nil, os.ErrPermission
	}
	if m.ioErr != nil {
		if err, ok := m.ioErr[p]; ok {
			return nil, err
		}
	}
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}

func (m richMemReader) Readlink(p string) (string, error) {
	if v, ok := m.links[p]; ok {
		return v, nil
	}
	return "", fs.ErrNotExist
}

func (m richMemReader) Names(p string, limit int) ([]string, bool, error) {
	if m.dirList != nil {
		if names, ok := m.dirList[p]; ok {
			if limit > 0 && len(names) > limit {
				return names[:limit], true, nil
			}
			return names, false, nil
		}
	}
	return nil, false, fs.ErrNotExist
}

func testNLA(typ uint16, payload []byte) []byte {
	l := 4 + len(payload)
	pad := (4 - (l % 4)) % 4
	buf := make([]byte, l+pad)
	binary.LittleEndian.PutUint16(buf[0:2], uint16(l))
	binary.LittleEndian.PutUint16(buf[2:4], typ)
	copy(buf[4:], payload)
	return buf
}

func testU32BE(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func testU32LE(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func testExprElem(name string, data []byte) []byte {
	inner := append(testNLA(nftaExprName, []byte(name+"\x00")), testNLA(nftaExprData|nlaFNested, data)...)
	return testNLA(nftaListElem|nlaFNested, inner)
}

func TestNFTNetlinkDecodersComprehensive(t *testing.T) {
	// buildNFTRequest + parseNetlinkFrames + parseNLMsgError
	req := buildNFTRequest(nftMsgGetTable, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, 42, nfProtoInet, testNLA(nftaTableName, []byte("filter\x00")))
	frames, err := parseNetlinkFrames(req)
	if err != nil || len(frames) != 1 || frames[0].seq != 42 {
		t.Fatalf("parseNetlinkFrames(buildNFTRequest) failed: frames=%+v err=%v", frames, err)
	}
	// Multi-frame buffer including unaligned length with padding
	f1 := make([]byte, 20)
	binary.LittleEndian.PutUint32(f1[0:4], 18) // unaligned -> aligned 20
	binary.LittleEndian.PutUint16(f1[4:6], unix.NLMSG_NOOP)
	f2 := make([]byte, 16)
	binary.LittleEndian.PutUint32(f2[0:4], 16)
	binary.LittleEndian.PutUint16(f2[4:6], unix.NLMSG_DONE)
	multi, err := parseNetlinkFrames(append(f1, f2...))
	if err != nil || len(multi) != 2 {
		t.Fatalf("expected 2 frames, got %d err=%v", len(multi), err)
	}
	// Trailing unaligned frame where aligned > len(b)
	unalignedTail := make([]byte, 18)
	binary.LittleEndian.PutUint32(unalignedTail[0:4], 18)
	if tailFrames, err := parseNetlinkFrames(unalignedTail); err != nil || len(tailFrames) != 1 {
		t.Fatalf("expected 1 tail frame, got %d err=%v", len(tailFrames), err)
	}
	// Malformed frame length
	badLen := make([]byte, 16)
	binary.LittleEndian.PutUint32(badLen[0:4], 8)
	if _, err := parseNetlinkFrames(badLen); err == nil {
		t.Fatal("expected error for malformed netlink frame length")
	}

	// parseNLMsgError
	if got := parseNLMsgError([]byte{1, 2}); got != int32(unix.EINVAL) {
		t.Fatalf("expected EINVAL for short nlmsgerr, got %d", got)
	}
	negPerm := make([]byte, 4)
	vNeg := -int32(unix.EPERM)
	binary.LittleEndian.PutUint32(negPerm, uint32(vNeg))
	if got := parseNLMsgError(negPerm); got != int32(unix.EPERM) {
		t.Fatalf("expected EPERM from negative nlmsgerr, got %d", got)
	}
	if got := parseNLMsgError(testU32LE(0)); got != 0 {
		t.Fatalf("expected 0 for ACK nlmsgerr, got %d", got)
	}
	if got := parseNLMsgError(testU32LE(uint32(unix.ENOENT))); got != int32(unix.ENOENT) {
		t.Fatalf("expected ENOENT, got %d", got)
	}

	// parseNLAttrs edge cases: depth cap, bad length, unaligned tail
	if attrs := parseNLAttrs([]byte{4, 0, 1, 0}, maxAttrDepth+1); attrs != nil {
		t.Fatalf("expected nil when depth > maxAttrDepth, got %+v", attrs)
	}
	if attrs := parseNLAttrs([]byte{2, 0, 1, 0}, 0); len(attrs) != 0 {
		t.Fatalf("expected 0 attrs for aLen < 4, got %+v", attrs)
	}
	if attrs := parseNLAttrs([]byte{6, 0, 1, 0, 'a', 'b'}, 0); len(attrs) != 1 {
		t.Fatalf("expected 1 attr for unaligned tail, got %+v", attrs)
	}

	// cString without NUL
	if got := cString([]byte{'a', 'b', 'c'}); got != "abc" {
		t.Fatalf("expected abc, got %q", got)
	}

	// nfFamily all branches
	famCases := map[uint8]Family{
		nfProtoIPv4:   FamilyIP,
		nfProtoIPv6:   FamilyIP6,
		nfProtoInet:   FamilyInet,
		nfProtoARP:    FamilyARP,
		nfProtoBridge: FamilyBridge,
		nfProtoNetdev: FamilyNetdev,
		99:            FamilyOther,
	}
	for raw, want := range famCases {
		if got := nfFamily(raw); got != want {
			t.Fatalf("nfFamily(%d)=%q want %q", raw, got, want)
		}
	}

	// nfHookName all branches
	if got := nfHookName(FamilyNetdev, 0); got != HookIngress {
		t.Fatalf("expected ingress, got %q", got)
	}
	if got := nfHookName(FamilyNetdev, 1); got != HookNone {
		t.Fatalf("expected none for netdev hook 1, got %q", got)
	}
	hookCases := map[uint32]Hook{
		0: HookPrerouting,
		1: HookInput,
		2: HookForward,
		3: HookOutput,
		4: HookPostrouting,
		9: HookNone,
	}
	for num, want := range hookCases {
		if got := nfHookName(FamilyInet, num); got != want {
			t.Fatalf("nfHookName(inet, %d)=%q want %q", num, got, want)
		}
	}

	// parseNFTTableMsg dormant & active & missing name
	tblAttrs := append(testNLA(nftaTableName, []byte("filter\x00")), testNLA(nftaTableFlags, testU32BE(0x1))...)
	tbl, ok := parseNFTTableMsg(nfProtoIPv4, tblAttrs)
	if !ok || tbl.Family != FamilyIP || tbl.Name != "filter" || !tbl.Dormant {
		t.Fatalf("unexpected table: %+v ok=%v", tbl, ok)
	}
	if _, ok := parseNFTTableMsg(nfProtoIPv4, testNLA(nftaTableFlags, testU32BE(0))); ok {
		t.Fatal("expected table without name to fail")
	}

	// parseNFTChainMsg with type & accept policy
	chainAttrs := append(testNLA(nftaChainTable, []byte("filter\x00")), testNLA(nftaChainName, []byte("in\x00"))...)
	chainAttrs = append(chainAttrs, testNLA(nftaChainType, []byte("filter\x00"))...)
	chainAttrs = append(chainAttrs, testNLA(nftaChainPolicy, testU32BE(nfAccept))...)
	ch, ok := parseNFTChainMsg(nfProtoIPv6, chainAttrs)
	if !ok || ch.Family != FamilyIP6 || ch.Type != "filter" || ch.Policy != PolicyAccept {
		t.Fatalf("unexpected chain: %+v ok=%v", ch, ok)
	}

	// parseNFTSetMsg with map, dynamic, verdict flags
	setAttrs := append(testNLA(nftaSetTable, []byte("filter\x00")), testNLA(nftaSetName, []byte("vmap\x00"))...)
	setAttrs = append(setAttrs, testNLA(nftaSetFlags, testU32BE(nftSetMap|nftSetDynamic))...)
	setAttrs = append(setAttrs, testNLA(nftaSetDataType, testU32BE(0xffffff00))...)
	st, ok := parseNFTSetMsg(nfProtoInet, setAttrs)
	if !ok || !st.IsMap || !st.Dynamic || !st.IsVerdict {
		t.Fatalf("unexpected set: %+v ok=%v", st, ok)
	}

	// attachRulesToChains
	rs := Ruleset{
		Chains: []Chain{{Family: FamilyInet, Table: "filter", Name: "input"}},
		Rules: []Rule{
			{Family: FamilyInet, Table: "filter", Chain: "input", Handle: 7, Verdict: VerdictAccept},
			{Family: FamilyInet, Table: "filter", Chain: "other", Handle: 8, Verdict: VerdictDrop},
		},
	}
	attachRulesToChains(&rs)
	if len(rs.Chains[0].Rules) != 1 || rs.Chains[0].Rules[0].Handle != 7 {
		t.Fatalf("attachRulesToChains failed: %+v", rs.Chains[0].Rules)
	}

	// decodeMetaExpr all keys + other
	for _, tc := range []struct {
		key  uint32
		want string
	}{
		{nftMetaIIFName, "iifname"},
		{nftMetaOIFName, "oifname"},
		{nftMetaL4Proto, "l4proto"},
		{nftMetaNFProto, "nfproto"},
		{999, "meta_other"},
	} {
		got := decodeMetaExpr(testNLA(nftaMetaKey, testU32BE(tc.key)))
		if got.kind != tc.want {
			t.Fatalf("decodeMetaExpr(%d)=%q want %q", tc.key, got.kind, tc.want)
		}
	}

	// decodePayloadExpr all IPv4/IPv6/transport/other combinations
	buildPayload := func(base, off, length uint32) []byte {
		b := append(testNLA(nftaPayloadBase, testU32BE(base)), testNLA(nftaPayloadOffset, testU32BE(off))...)
		b = append(b, testNLA(nftaPayloadLen, testU32BE(length))...)
		b = append(b, testNLA(nftaPayloadBase, []byte{1, 2})...) // bad len skipped
		return b
	}
	for _, tc := range []struct {
		fam    Family
		base   uint32
		off    uint32
		length uint32
		want   string
		v6     bool
	}{
		{FamilyIP, nftPayloadNetworkHeader, 9, 1, "l4proto", false},
		{FamilyIP, nftPayloadNetworkHeader, 12, 4, "src_addr", false},
		{FamilyIP, nftPayloadNetworkHeader, 16, 4, "dst_addr", false},
		{FamilyIP6, nftPayloadNetworkHeader, 6, 1, "l4proto", false},
		{FamilyIP6, nftPayloadNetworkHeader, 8, 16, "src_addr", true},
		{FamilyIP6, nftPayloadNetworkHeader, 24, 16, "dst_addr", true},
		{FamilyInet, nftPayloadTransportHeader, 0, 2, "sport", false},
		{FamilyInet, nftPayloadTransportHeader, 2, 2, "dport", false},
		{FamilyInet, nftPayloadNetworkHeader, 100, 4, "payload_other", false},
	} {
		got := decodePayloadExpr(tc.fam, buildPayload(tc.base, tc.off, tc.length))
		if got.kind != tc.want || got.addrV6 != tc.v6 {
			t.Fatalf("decodePayloadExpr(%v,%d,%d,%d)=%+v want %q v6=%v", tc.fam, tc.base, tc.off, tc.length, got, tc.want, tc.v6)
		}
	}

	// decodeCTExpr
	if got := decodeCTExpr(testNLA(nftaCtKey, testU32BE(nftCtState))); got.kind != "ct_state" {
		t.Fatalf("expected ct_state, got %+v", got)
	}
	if got := decodeCTExpr(testNLA(nftaCtKey, testU32BE(99))); got.kind != "ct_other" {
		t.Fatalf("expected ct_other, got %+v", got)
	}

	// cmpOpString, protoName, decodeCTStateBits, formatAddrWithMask, countMaskBits, extractDataValue
	for op, want := range map[uint32]string{
		nftCmpEq: "eq", nftCmpNeq: "neq", nftCmpLt: "lt", nftCmpLte: "lte", nftCmpGt: "gt", nftCmpGte: "gte", 77: "unknown",
	} {
		if got := cmpOpString(op); got != want {
			t.Fatalf("cmpOpString(%d)=%q want %q", op, got, want)
		}
	}
	for p, want := range map[uint8]string{
		1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 132: "proto/132",
	} {
		if got := protoName(p); got != want {
			t.Fatalf("protoName(%d)=%q want %q", p, got, want)
		}
	}
	ctStates := decodeCTStateBits(1 | 2 | 4 | 8 | 64)
	if strings.Join(ctStates, ",") != "invalid,established,related,new,untracked" {
		t.Fatalf("unexpected decodeCTStateBits: %v", ctStates)
	}
	if got := formatAddrWithMask([]byte{192, 168, 1, 1}, nil); got != "192.168.1.1/32" {
		t.Fatalf("unexpected v4 /32: %q", got)
	}
	if got := formatAddrWithMask([]byte{10, 0, 0, 1}, []byte{255, 0, 255, 0}); got != "10.0.0.1/32" {
		t.Fatalf("expected non-contiguous mask fallback /32, got %q", got)
	}
	v6Addr := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	v6Mask := []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if got := formatAddrWithMask(v6Addr, v6Mask); got != "2001:db8::1/32" {
		t.Fatalf("unexpected v6 masked addr: %q", got)
	}
	if got := formatAddrWithMask(v6Addr, nil); got != "2001:db8::1/128" {
		t.Fatalf("unexpected v6 /128: %q", got)
	}
	if got := formatAddrWithMask([]byte{1, 2}, nil); got != "" {
		t.Fatalf("expected empty for invalid addr len, got %q", got)
	}
	if got := extractDataValue(testNLA(99, []byte{1})); got != nil {
		t.Fatalf("expected nil extractDataValue, got %v", got)
	}

	// decodeCmpExpr all kinds + failure branches
	makeCmp := func(op uint32, val []byte) []byte {
		return append(testNLA(nftaCmpOp, testU32BE(op)), testNLA(nftaCmpData|nlaFNested, testNLA(nftaDataValue, val))...)
	}
	if _, ok := decodeCmpExpr(regSource{kind: ""}, makeCmp(nftCmpEq, []byte{6})); ok {
		t.Fatal("expected empty regSource to fail cmp")
	}
	if _, ok := decodeCmpExpr(regSource{kind: "meta_other"}, makeCmp(nftCmpEq, []byte{6})); ok {
		t.Fatal("expected _other regSource to fail cmp")
	}
	if _, ok := decodeCmpExpr(regSource{kind: "bogus"}, makeCmp(nftCmpEq, []byte{6})); ok {
		t.Fatal("expected bogus regSource to fail cmp")
	}
	if m, ok := decodeCmpExpr(regSource{kind: "iifname"}, makeCmp(nftCmpNeq, []byte("lo\x00"))); !ok || !m.Invert || m.Values[0] != "lo" {
		t.Fatalf("unexpected iifname cmp: %+v ok=%v", m, ok)
	}
	if m, ok := decodeCmpExpr(regSource{kind: "l4proto"}, makeCmp(nftCmpEq, []byte{6})); !ok || m.Values[0] != "tcp" {
		t.Fatalf("unexpected l4proto cmp: %+v ok=%v", m, ok)
	}
	if m, ok := decodeCmpExpr(regSource{kind: "nfproto"}, makeCmp(nftCmpEq, []byte{nfProtoIPv6})); !ok || m.Values[0] != "ip6" {
		t.Fatalf("unexpected nfproto cmp: %+v ok=%v", m, ok)
	}
	if m, ok := decodeCmpExpr(regSource{kind: "src_addr", mask: []byte{255, 255, 0, 0}}, makeCmp(nftCmpEq, []byte{10, 20, 0, 0})); !ok || m.Values[0] != "10.20.0.0/16" {
		t.Fatalf("unexpected src_addr cmp: %+v ok=%v", m, ok)
	}
	if m, ok := decodeCmpExpr(regSource{kind: "ct_state", mask: testU32LE(2 | 4)}, makeCmp(nftCmpNeq, testU32LE(0))); !ok || len(m.Values) != 2 {
		t.Fatalf("unexpected ct_state masked cmp: %+v ok=%v", m, ok)
	}
	if m, ok := decodeCmpExpr(regSource{kind: "ct_state"}, makeCmp(nftCmpEq, testU32LE(8))); !ok || len(m.Values) != 1 || m.Values[0] != "new" {
		t.Fatalf("unexpected ct_state val cmp: %+v ok=%v", m, ok)
	}

	// decodeLookupExpr
	lk1 := decodeLookupExpr(regSource{kind: "dport"}, append(testNLA(nftaLookupSet, []byte("ports\x00")), testNLA(nftaLookupFlags, testU32BE(0x1))...))
	if lk1.Kind != "dport" || !lk1.Invert || lk1.Values[0] != "@ports" {
		t.Fatalf("unexpected lookup1: %+v", lk1)
	}
	lk2 := decodeLookupExpr(regSource{}, testNLA(nftaLookupSet, []byte("anon\x00")))
	if lk2.Kind != "set_lookup" || lk2.Invert || lk2.Values[0] != "@anon" {
		t.Fatalf("unexpected lookup2: %+v", lk2)
	}

	// decodeImmediateExpr all verdict codes
	verdictCases := []struct {
		code  int32
		chain string
		want  Verdict
	}{
		{nfAccept, "", VerdictAccept},
		{nfDrop, "", VerdictDrop},
		{nftJump, "sub1", VerdictJump},
		{nftGoto, "sub2", VerdictGoto},
		{nftReturn, "", VerdictReturn},
		{nftContinue, "", VerdictContinue},
		{-99, "", VerdictUnknown},
	}
	for _, tc := range verdictCases {
		vAttrs := testNLA(nftaVerdictCode, testU32BE(uint32(tc.code)))
		if tc.chain != "" {
			vAttrs = append(vAttrs, testNLA(nftaVerdictChain, []byte(tc.chain+"\x00"))...)
		}
		imm := testNLA(nftaImmediateData|nlaFNested, append(testNLA(nftaDataValue, []byte{1}), testNLA(nftaDataVerdict|nlaFNested, vAttrs)...))
		var r Rule
		decodeImmediateExpr(imm, &r)
		if r.Verdict != tc.want || r.TargetChain != tc.chain {
			t.Fatalf("decodeImmediateExpr(%d)=%q/%q want %q/%q", tc.code, r.Verdict, r.TargetChain, tc.want, tc.chain)
		}
	}

	// parseNFTRuleMsg exercising handle + all expression branches in decodeRuleExpressions
	handleBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(handleBytes, 12345)
	exprs := testNLA(99, []byte{1, 2, 3, 4}) // non-nftaListElem skipped
	exprs = append(exprs, testExprElem("meta", testNLA(nftaMetaKey, testU32BE(nftMetaIIFName)))...)
	exprs = append(exprs, testExprElem("cmp", makeCmp(nftCmpEq, []byte("eth0\x00")))...)
	exprs = append(exprs, testExprElem("ct", testNLA(nftaCtKey, testU32BE(nftCtState)))...)
	exprs = append(exprs, testExprElem("bitwise", testNLA(nftaBitwiseMask|nlaFNested, testNLA(nftaDataValue, testU32LE(2|4))))...)
	exprs = append(exprs, testExprElem("cmp", makeCmp(nftCmpNeq, testU32LE(0)))...)
	exprs = append(exprs, testExprElem("meta", testNLA(nftaMetaKey, testU32BE(999)))...) // meta_other
	exprs = append(exprs, testExprElem("cmp", makeCmp(nftCmpEq, []byte{1}))...)          // unsupported cmp
	exprs = append(exprs, testExprElem("lookup", testNLA(nftaLookupSet, []byte("allowed\x00")))...)
	exprs = append(exprs, testExprElem("counter", nil)...)
	exprs = append(exprs, testExprElem("reject", nil)...)
	exprs = append(exprs, testExprElem("nat", nil)...)
	exprs = append(exprs, testExprElem("masq", nil)...)
	exprs = append(exprs, testExprElem("redir", nil)...)
	exprs = append(exprs, testExprElem("match", nil)...)
	exprs = append(exprs, testExprElem("osf", nil)...)

	ruleAttrs := append(testNLA(nftaRuleTable, []byte("filter\x00")), testNLA(nftaRuleChain, []byte("input\x00"))...)
	ruleAttrs = append(ruleAttrs, testNLA(nftaRuleHandle, handleBytes)...)
	ruleAttrs = append(ruleAttrs, testNLA(nftaRuleExpressions|nlaFNested, exprs)...)
	rule, ok := parseNFTRuleMsg(nfProtoInet, ruleAttrs)
	if !ok || rule.Handle != 12345 || !rule.IsNAT || !rule.IsIptablesCompat || !rule.HasUnsupportedExpr || rule.Verdict != VerdictRedirect {
		t.Fatalf("unexpected complex nft rule: %+v ok=%v", rule, ok)
	}

	// classifyNetlinkErr all branches
	for _, tc := range []struct {
		err   error
		perm  bool
		unsup bool
	}{
		{unix.EPERM, true, false},
		{unix.EACCES, true, false},
		{os.ErrPermission, true, false},
		{unix.EPROTONOSUPPORT, false, true},
		{unix.EAFNOSUPPORT, false, true},
		{unix.ENOSYS, false, true},
		{unix.ENOENT, false, true},
		{errors.New("timeout"), false, false},
	} {
		var r Ruleset
		classifyNetlinkErr(&r, tc.err)
		if r.PermissionDenied != tc.perm || r.UnsupportedKernel != tc.unsup || r.Complete {
			t.Fatalf("classifyNetlinkErr(%v)=%+v want perm=%v unsup=%v", tc.err, r, tc.perm, tc.unsup)
		}
	}

	// KernelNFTDumper with canceled context
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledRS := (KernelNFTDumper{}).DumpNFTables(cctx)
	if canceledRS.Error == "" || canceledRS.Complete {
		t.Fatalf("expected error on canceled context, got %+v", canceledRS)
	}

	// Non-nftaImmediateData attribute skipped in decodeImmediateExpr
	var rSkip Rule
	decodeImmediateExpr(testNLA(99, []byte{1, 2, 3, 4}), &rSkip)
	if rSkip.Verdict != "" {
		t.Fatalf("expected empty verdict for unrelated immediate attr, got %+v", rSkip)
	}

	// Direct nftGetGen / nftDumpMessages error handling on invalid fd
	var seq uint32 = 1
	if _, err := nftGetGen(context.Background(), -1, &seq); err == nil {
		t.Fatal("expected error from nftGetGen on invalid fd")
	}
	var msgs, nbytes int
	if _, _, _, err := nftDumpMessages(context.Background(), -1, &seq, nftMsgGetTable, nil, &msgs, &nbytes); err == nil {
		t.Fatal("expected error from nftDumpMessages on invalid fd")
	}

	// Safe read-only live KernelNFTDumper invocation (succeeds with CAP_NET_ADMIN or returns PermissionDenied/UnsupportedKernel when unprivileged)
	liveRS := (KernelNFTDumper{Timeout: 500 * time.Millisecond}).DumpNFTables(context.Background())
	if liveRS.Backend != "nftables" && liveRS.Backend != "iptables-nft" {
		t.Fatalf("unexpected backend from KernelNFTDumper: %+v", liveRS)
	}
}

func buildLegacyIPv4Entry(src, dst, smsk, dmsk [4]byte, inIf, outIf string, proto uint16, inv uint8, matches []byte, targetName string, stdVerdict int32) []byte {
	hdr := make([]byte, iptEntryHdrSize)
	copy(hdr[0:4], src[:])
	copy(hdr[4:8], dst[:])
	copy(hdr[8:12], smsk[:])
	copy(hdr[12:16], dmsk[:])
	copy(hdr[16:32], inIf)
	copy(hdr[32:48], outIf)
	binary.LittleEndian.PutUint16(hdr[80:82], proto)
	hdr[83] = inv

	targetSize := xtTargetHdrSize + 8
	target := make([]byte, targetSize)
	binary.LittleEndian.PutUint16(target[0:2], uint16(targetSize))
	copy(target[2:31], targetName)
	binary.LittleEndian.PutUint32(target[xtTargetHdrSize:xtTargetHdrSize+4], uint32(stdVerdict))

	targetOff := iptEntryHdrSize + len(matches)
	nextOff := targetOff + len(target)
	binary.LittleEndian.PutUint16(hdr[iptTargetOffsetPos:iptTargetOffsetPos+2], uint16(targetOff))
	binary.LittleEndian.PutUint16(hdr[iptTargetOffsetPos+2:iptTargetOffsetPos+4], uint16(nextOff))

	out := append(hdr, matches...)
	out = append(out, target...)
	return out
}

func buildLegacyIPv6Entry(src, dst, smsk, dmsk [16]byte, inIf, outIf string, proto uint16, flags, inv uint8, matches []byte, targetName string, stdVerdict int32) []byte {
	hdr := make([]byte, ip6tEntryHdrSize)
	copy(hdr[0:16], src[:])
	copy(hdr[16:32], dst[:])
	copy(hdr[32:48], smsk[:])
	copy(hdr[48:64], dmsk[:])
	copy(hdr[64:80], inIf)
	copy(hdr[80:96], outIf)
	binary.LittleEndian.PutUint16(hdr[128:130], proto)
	hdr[131] = flags
	hdr[132] = inv

	targetSize := xtTargetHdrSize + 8
	target := make([]byte, targetSize)
	binary.LittleEndian.PutUint16(target[0:2], uint16(targetSize))
	copy(target[2:31], targetName)
	binary.LittleEndian.PutUint32(target[xtTargetHdrSize:xtTargetHdrSize+4], uint32(stdVerdict))

	targetOff := ip6tEntryHdrSize + len(matches)
	nextOff := targetOff + len(target)
	binary.LittleEndian.PutUint16(hdr[ip6tTargetOffsetPos:ip6tTargetOffsetPos+2], uint16(targetOff))
	binary.LittleEndian.PutUint16(hdr[ip6tTargetOffsetPos+2:ip6tTargetOffsetPos+4], uint16(nextOff))

	out := append(hdr, matches...)
	out = append(out, target...)
	return out
}

func buildXTMatch(name string, payload []byte) []byte {
	size := 32 + len(payload)
	b := make([]byte, size)
	binary.LittleEndian.PutUint16(b[0:2], uint16(size))
	copy(b[2:31], name)
	copy(b[32:], payload)
	return b
}

func TestLegacyIPTablesParsersAndDumpEdgeCases(t *testing.T) {
	if !allZero([]byte{0, 0, 0}) || allZero([]byte{0, 1, 0}) {
		t.Fatal("allZero failed")
	}

	// getsockoptBytes validation
	var l uint32
	if err := getsockoptBytes(-1, unix.SOL_IP, iptSoGetInfo, nil, &l); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("expected EINVAL for empty buf, got %v", err)
	}
	buf1 := make([]byte, 4)
	l = 4
	if err := getsockoptBytes(-1, unix.SOL_IP, iptSoGetInfo, buf1, &l); err == nil {
		t.Fatal("expected error for invalid fd")
	}

	// Build IPv4 rules with matches + every target kind
	tcpSingle := make([]byte, 8)
	binary.LittleEndian.PutUint16(tcpSingle[4:6], 22)
	binary.LittleEndian.PutUint16(tcpSingle[6:8], 22)
	udpRange := make([]byte, 8)
	binary.LittleEndian.PutUint16(udpRange[4:6], 8000)
	binary.LittleEndian.PutUint16(udpRange[6:8], 8080)

	matches1 := append(buildXTMatch("tcp", tcpSingle), buildXTMatch("conntrack", make([]byte, 8))...)
	matches1 = append(matches1, buildXTMatch("comment", make([]byte, 8))...)
	e1 := buildLegacyIPv4Entry(
		[4]byte{10, 0, 0, 0}, [4]byte{192, 168, 1, 1},
		[4]byte{255, 0, 0, 0}, [4]byte{255, 255, 255, 255},
		"eth0", "eth1", 6, 0x1f, matches1, "", xtVerdictAccept,
	)

	matches2 := append(buildXTMatch("udp", udpRange), buildXTMatch("multiport", make([]byte, 8))...)
	e2 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 17, 0, matches2, "REJECT", 0)
	e3 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "MASQUERADE", 0)
	e4 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "DNAT", 0)
	e5 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "SNAT", 0)
	e6 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "REDIRECT", 0)
	e7 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "LOG", 0)
	e8 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "standard", xtVerdictReturn)
	e9 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "standard", 128) // jump offset
	e10 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "standard", -99)
	e11 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "TPROXY", 0)
	// Malformed match size (< 32)
	badMatch := make([]byte, 32)
	binary.LittleEndian.PutUint16(badMatch[0:2], 16)
	e12 := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, badMatch, "standard", xtVerdictDrop)
	underflowAccept := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "", xtVerdictAccept)

	var blob []byte
	for _, e := range [][]byte{e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12} {
		blob = append(blob, e...)
	}
	ufOff := uint32(len(blob))
	blob = append(blob, underflowAccept...)

	var hookEntry, underflow [nfInetNumHooks]uint32
	hookEntry[1] = 0
	underflow[1] = ufOff
	chains, rules, trunc, err := parseLegacyEntries(FamilyIP, "nat", 1<<1, hookEntry, underflow, blob, false)
	if err != nil || trunc {
		t.Fatalf("parseLegacyEntries v4 failed: trunc=%v err=%v", trunc, err)
	}
	if len(chains) != 1 || chains[0].Type != "nat" || chains[0].Policy != PolicyAccept {
		t.Fatalf("unexpected v4 chain: %+v", chains)
	}
	if len(rules) != 12 {
		t.Fatalf("expected 12 rules, got %d", len(rules))
	}
	if rules[0].Verdict != VerdictAccept || len(rules[0].Matches) < 6 {
		t.Fatalf("unexpected rule 0: %+v", rules[0])
	}
	if rules[1].Verdict != VerdictReject || !rules[1].HasUnsupportedExpr {
		t.Fatalf("unexpected rule 1: %+v", rules[1])
	}
	if !rules[2].IsNAT || rules[2].Verdict != VerdictMasquerade || rules[3].Verdict != VerdictDNAT || rules[4].Verdict != VerdictSNAT || rules[5].Verdict != VerdictRedirect {
		t.Fatalf("unexpected NAT rules: %+v", rules[2:6])
	}
	if rules[6].Verdict != VerdictContinue || rules[7].Verdict != VerdictReturn || rules[8].Verdict != VerdictJump || rules[9].Verdict != VerdictUnknown || rules[10].Verdict != VerdictUnknown || !rules[10].HasUnsupportedExpr || !rules[11].HasUnsupportedExpr || rules[11].Verdict != VerdictDrop {
		t.Fatalf("unexpected verdict rules: %+v", rules[6:12])
	}

	// IPv6 parseLegacyEntries + parseLegacyRule
	v6Src := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	v6Mask := [16]byte{0xff, 0xff, 0xff, 0xff}
	v6Dst := [16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	v6DstMask := [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	e6Rule := buildLegacyIPv6Entry(v6Src, v6Dst, v6Mask, v6DstMask, "eth0", "eth1", 6, 0x01, 0x05, buildXTMatch("state", make([]byte, 8)), "", xtVerdictDrop)
	e6UF := buildLegacyIPv6Entry([16]byte{}, [16]byte{}, [16]byte{}, [16]byte{}, "", "", 0, 0, 0, nil, "", xtVerdictDrop)
	v6Blob := append(append([]byte{}, e6Rule...), e6UF...)
	var h6, u6 [nfInetNumHooks]uint32
	u6[1] = uint32(len(e6Rule))
	c6, r6, trunc6, err6 := parseLegacyEntries(FamilyIP6, "filter", 1<<1, h6, u6, v6Blob, true)
	if err6 != nil || trunc6 || len(c6) != 1 || c6[0].Policy != PolicyDrop || len(r6) != 1 || len(r6[0].Matches) != 6 {
		t.Fatalf("unexpected v6 parse: chains=%+v rules=%+v trunc=%v err=%v", c6, r6, trunc6, err6)
	}

	// Out-of-bounds offsets and malformed entry offset truncation
	var badUF [nfInetNumHooks]uint32
	badUF[1] = 9999
	if _, _, truncErr, err := parseLegacyEntries(FamilyIP, "filter", 1<<1, [nfInetNumHooks]uint32{}, badUF, blob, false); err == nil || !truncErr {
		t.Fatalf("expected error + truncated for OOB offsets, got trunc=%v err=%v", truncErr, err)
	}
	badEntry := make([]byte, iptEntryHdrSize*2)
	binary.LittleEndian.PutUint16(badEntry[iptTargetOffsetPos:iptTargetOffsetPos+2], 10) // < hdrSize
	binary.LittleEndian.PutUint16(badEntry[iptTargetOffsetPos+2:iptTargetOffsetPos+4], iptEntryHdrSize)
	var uBad [nfInetNumHooks]uint32
	uBad[1] = iptEntryHdrSize
	if _, _, truncBad, err := parseLegacyEntries(FamilyIP, "filter", 1<<1, [nfInetNumHooks]uint32{}, uBad, badEntry, false); err != nil || !truncBad {
		t.Fatalf("expected truncated for bad entry offsets, got trunc=%v err=%v", truncBad, err)
	}

	// readLegacyEntryVerdict edge cases
	if _, ok := readLegacyEntryVerdict([]byte{1, 2, 3}, iptEntryHdrSize, iptTargetOffsetPos); ok {
		t.Fatal("expected false for short entry")
	}
	nonStd := buildLegacyIPv4Entry([4]byte{}, [4]byte{}, [4]byte{}, [4]byte{}, "", "", 0, 0, nil, "REJECT", 0)
	if _, ok := readLegacyEntryVerdict(nonStd, iptEntryHdrSize, iptTargetOffsetPos); ok {
		t.Fatal("expected false for non-standard target")
	}

	// KernelLegacyDumper deterministic proc reader paths
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rs := (KernelLegacyDumper{}).DumpLegacy(cctx, richMemReader{}, false); rs.Error == "" {
		t.Fatalf("expected error for canceled context, got %+v", rs)
	}
	if rs := (KernelLegacyDumper{}).DumpLegacy(context.Background(), richMemReader{}, false); !rs.Complete || rs.Present {
		t.Fatalf("expected absent+complete when /proc/net/ip_tables_names missing, got %+v", rs)
	}
	if rs := (KernelLegacyDumper{}).DumpLegacy(context.Background(), richMemReader{}, true); !rs.Complete || rs.Present {
		t.Fatalf("expected absent+complete when /proc/net/ip6_tables_names missing, got %+v", rs)
	}
	pidPath := fmt.Sprintf("%d/net/ip_tables_names", os.Getpid())
	permProc := richMemReader{denied: map[string]bool{pidPath: true}}
	if rs := (KernelLegacyDumper{}).DumpLegacy(context.Background(), permProc, false); !rs.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %+v", rs)
	}
	ioProc := richMemReader{ioErr: map[string]error{pidPath: errors.New("proc io error")}}
	if rs := (KernelLegacyDumper{}).DumpLegacy(context.Background(), ioProc, false); !rs.UnsupportedKernel {
		t.Fatalf("expected UnsupportedKernel on io error, got %+v", rs)
	}
	emptyProc := richMemReader{files: map[string]string{"net/ip_tables_names": "  \n\n"}}
	if rs := (KernelLegacyDumper{}).DumpLegacy(context.Background(), emptyProc, false); !rs.Complete || rs.Present {
		t.Fatalf("expected absent+complete for empty table list, got %+v", rs)
	}
}

func TestPolicyAndCollectorComprehensive(t *testing.T) {
	// Descriptor
	desc := (Collector{}).Descriptor()
	if desc.ID != "firewall" || desc.Version == "" || len(desc.Features) == 0 {
		t.Fatalf("unexpected descriptor: %+v", desc)
	}

	// parseNftConfInputDrop edge cases
	if !parseNftConfInputDrop("# comment\ntable inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n  }\n}\n") {
		t.Fatal("expected parseNftConfInputDrop=true for policy drop")
	}
	if !parseNftConfInputDrop("table inet filter {\n  chain input {\n    type filter hook input priority 0;\n    policy reject # inline comment\n  }\n}\n") {
		t.Fatal("expected parseNftConfInputDrop=true for policy reject")
	}
	if parseNftConfInputDrop("table inet filter {\n  chain input {\n    type filter hook input priority 0; policy accept;\n  }\n  chain forward {\n    type filter hook forward priority 0; policy drop;\n  }\n}\n") {
		t.Fatal("expected parseNftConfInputDrop=false when only forward drops")
	}
	if parseUFWEnabled("# comment\n\nENABLED=no\n") {
		t.Fatal("expected parseUFWEnabled=false")
	}
	if parseUFWEnabled("# only comment\nOTHER=yes\n") {
		t.Fatal("expected parseUFWEnabled=false when ENABLED missing")
	}
	if got := parseUFWDefaultInput("# comment\n\nDEFAULT_INPUT_POLICY=\"reject\"\n"); got != "REJECT" {
		t.Fatalf("expected REJECT, got %q", got)
	}
	if got := parseUFWDefaultInput("OTHER=1\n"); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
	if !parseSavedIPTablesInputDrop("# comment\n-P INPUT REJECT\n") || parseSavedIPTablesInputDrop(":INPUT ACCEPT [0:0]\n") {
		t.Fatal("parseSavedIPTablesInputDrop failed")
	}

	// errCodeForRuleset all branches
	if errCodeForRuleset(Ruleset{PermissionDenied: true}) != "PERMISSION_DENIED" ||
		errCodeForRuleset(Ruleset{GenerationChanged: true}) != "CONCURRENT_MODIFICATION" ||
		errCodeForRuleset(Ruleset{Truncated: true}) != "RESOURCE_LIMIT" ||
		errCodeForRuleset(Ruleset{}) != "FIREWALL_INSPECT_ERROR" {
		t.Fatal("errCodeForRuleset mismatch")
	}

	// Collector canceled context
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	bc := (Collector{}).Collect(cctx)
	if bc.Coverage.Inconclusive != 1 {
		t.Fatalf("expected inconclusive=1 on canceled ctx, got %+v", bc.Coverage)
	}

	// Collector with UnsupportedKernel nft, nil Proc, unreadable configs, BPF pins, and rich persistent configs
	rootAll := richMemReader{
		files: map[string]string{
			"etc/ufw/ufw.conf":             "ENABLED=yes\n",
			"etc/nftables.conf":            "table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n",
			"etc/sysconfig/iptables":       ":INPUT DROP [0:0]\n",
			"etc/sysconfig/ip6tables":      ":INPUT DROP [0:0]\n",
			"etc/firewalld/firewalld.conf": "DefaultZone=public\n",
		},
		denied: map[string]bool{
			"etc/default/ufw":       true,
			"etc/iptables/rules.v4": true,
			"etc/iptables/rules.v6": true,
		},
		dirList: map[string][]string{
			"sys/fs/bpf": {"cilium_tc_ingress", "xdp_filter", "unrelated_map"},
		},
	}
	bUnsup := (Collector{
		Root:      rootAll,
		Proc:      nil,
		Processes: []domain.Process{{ID: "p1", PID: 1, Name: "python", Executable: "/usr/sbin/firewalld"}},
		Sockets:   []domain.Socket{{ID: "s1", Protocol: "tcp", Address: "0.0.0.0", Port: 80, State: "LISTEN"}},
		HostID:    "h1",
		NFT:       mockNFTDumper{rs: Ruleset{Backend: "nftables", UnsupportedKernel: true}},
		Legacy:    mockLegacyDumper{},
	}).Collect(context.Background())
	mUnsup := obsMap(bUnsup)
	if mUnsup["firewall.opaque_bpf_detected"].Value != "true" || !strings.Contains(mUnsup["firewall.opaque_bpf_detail"].Value, "cilium_tc_ingress") {
		t.Fatalf("expected opaque BPF detection, got %+v / %+v", mUnsup["firewall.opaque_bpf_detected"], mUnsup["firewall.opaque_bpf_detail"])
	}
	if bUnsup.Coverage.Unsupported < 1 {
		t.Fatalf("expected unsupported count >= 1, got %+v", bUnsup.Coverage)
	}

	// Collector with default-accept active filtering, legacy V4/V6 present, broad-accept, drift, allowed/blocked listeners
	legacyActiveV4 := Ruleset{
		Backend: "iptables-legacy", Present: true, Complete: true,
		Chains: []Chain{{
			Family: FamilyIP, Table: "filter", Name: "INPUT", Type: "filter", IsBase: true, Hook: HookInput, Policy: PolicyAccept,
			Rules: []Rule{
				{Matches: []Match{{Kind: "l4proto", Op: "eq", Values: []string{"tcp"}}, {Kind: "dport", Op: "eq", Values: []string{"23"}}}, Verdict: VerdictDrop},
			},
		}},
	}
	legacyBroadV6 := Ruleset{
		Backend: "ip6tables-legacy", Present: true, Complete: true,
		Chains: []Chain{{
			Family: FamilyIP6, Table: "filter", Name: "INPUT", Type: "filter", IsBase: true, Hook: HookInput, Policy: PolicyDrop,
			Rules: []Rule{
				{Matches: []Match{{Kind: "iifname", Op: "neq", Values: []string{"lo"}, Invert: true}}, Verdict: VerdictAccept},
			},
		}},
	}
	bLegacy := (Collector{
		Root: richMemReader{denied: map[string]bool{"etc/firewalld/firewalld.conf": true}},
		Proc: richMemReader{links: map[string]string{"self/ns/net": "net:[42]"}},
		Sockets: []domain.Socket{
			{ID: "s1", Protocol: "tcp", Address: "0.0.0.0", Port: 23, State: "listening", Namespace: "net:[42]"},
			{ID: "s2", Protocol: "tcp", Address: "0.0.0.0", Port: 80, State: "listening", Namespace: "net:[42]"},
			{ID: "s3", Protocol: "udp6", Family: "ipv6", Address: "::", Port: 53, State: "bound", Namespace: "net:[42]"},
			{ID: "s4", Protocol: "sctp", Address: "0.0.0.0", Port: 99, State: "listening", Namespace: "net:[42]"},
			{ID: "s5", Protocol: "tcp", Address: "0.0.0.0", Port: 0, State: "ESTABLISHED", Namespace: "net:[42]"},
			{ID: "s6", Protocol: "tcp", Address: "::1", Port: 8080, State: "listening", Namespace: "net:[42]"},
		},
		HostID: "h1",
		NFT:    mockNFTDumper{rs: completeEmptyRuleset("nftables")},
		Legacy: mockLegacyDumper{v4: legacyActiveV4, v6: legacyBroadV6},
	}).Collect(context.Background())
	mLeg := obsMap(bLegacy)
	if mLeg["firewall.ipv4.input_posture"].Value != "default-accept" || mLeg["firewall.ipv6.input_posture"].Value != "broad-accept-override" {
		t.Fatalf("unexpected postures: v4=%+v v6=%+v", mLeg["firewall.ipv4.input_posture"], mLeg["firewall.ipv6.input_posture"])
	}
	if mLeg["firewall.listeners_blocked_count"].Value != "1" || mLeg["firewall.listeners_allowed_count"].Value != "2" {
		t.Fatalf("unexpected listener counts: blocked=%+v allowed=%+v", mLeg["firewall.listeners_blocked_count"], mLeg["firewall.listeners_allowed_count"])
	}

	// Collector with incomplete legacy rulesets & generation change / truncation limitations
	bPart := (Collector{
		Root:   nil,
		Proc:   richMemReader{links: map[string]string{"self/ns/net": "net:[7]"}},
		HostID: "h1",
		NFT:    mockNFTDumper{rs: Ruleset{Backend: "nftables", GenerationChanged: true, Truncated: true, Error: "changed"}},
		Legacy: mockLegacyDumper{
			v4: Ruleset{Backend: "iptables-legacy", Complete: false, Truncated: true, Error: "trunc"},
			v6: Ruleset{Backend: "ip6tables-legacy", Complete: false, Error: "err"},
		},
	}).Collect(context.Background())
	if bPart.Coverage.Inconclusive < 3 {
		t.Fatalf("expected >= 3 inconclusive checks, got %+v", bPart.Coverage)
	}

	// Policy deep branches: dormant table, non-filter chain, goto/return/unconditional drop,
	// depth exceeded, step budget exceeded, dynamic/inverted sets, unknown policy, drift codes
	dormantAndGoto := Ruleset{
		Backend: "nftables", Present: true, Complete: true,
		Tables: []Table{
			{Family: FamilyInet, Name: "dormant_tbl", Dormant: true},
			{Family: FamilyInet, Name: "filter"},
		},
		Sets: []Set{
			{Family: FamilyInet, Table: "filter", Name: "dyn_ports", Dynamic: true, Elements: []string{"80"}},
			{Family: FamilyInet, Table: "filter", Name: "static_ports", Elements: []string{"8000-8010"}},
		},
		Chains: []Chain{
			{Family: FamilyInet, Table: "dormant_tbl", Name: "input", IsBase: true, Hook: HookInput, Policy: PolicyDrop},
			{Family: FamilyInet, Table: "filter", Name: "nat_in", Type: "nat", IsBase: true, Hook: HookInput, Policy: PolicyDrop},
			{
				Family: FamilyInet, Table: "filter", Name: "input_a", IsBase: true, Hook: HookInput, Priority: 0, Policy: PolicyAccept,
				Rules: []Rule{
					{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "ct_state", Op: "bitmask", Values: []string{"new"}}, {Kind: "src_addr", Op: "eq", Values: []string{"0.0.0.0/0"}}}, Verdict: VerdictJump, TargetChain: "sub_ret"},
					{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "l4proto", Op: "neq", Values: []string{"udp"}}}, Verdict: VerdictJump, TargetChain: "sub_ports"},
					{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "iifname", Op: "eq", Values: []string{"eth0"}}}, Verdict: VerdictJump, TargetChain: "sub_allow"},
					{Family: FamilyInet, Table: "filter", Verdict: VerdictGoto, TargetChain: "sub_drop"},
				},
			},
			{
				Family: FamilyInet, Table: "filter", Name: "sub_ret",
				Rules: []Rule{{Matches: []Match{{Kind: "sport", Op: "eq", Values: []string{"1234"}}}, Verdict: VerdictReturn}, {Verdict: VerdictReturn}},
			},
			{
				Family: FamilyInet, Table: "filter", Name: "sub_ports",
				Rules: []Rule{
					{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "dport", Op: "in_set", Values: []string{"static_ports"}, Invert: true}, {Kind: "dport", Op: "eq", Values: []string{"8005"}}}, Verdict: VerdictAccept},
					{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "dport", Op: "in_set", Values: []string{"dyn_ports"}}}, Verdict: VerdictAccept},
					{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "dport", Op: "eq", Values: []string{"9000"}, Invert: true}, {Kind: "dport", Op: "eq", Values: []string{"9001"}}}, Verdict: VerdictAccept},
					{Family: FamilyInet, Table: "filter", Matches: []Match{{Kind: "oifname", Op: "eq", Values: []string{"eth0"}}}, Verdict: VerdictAccept},
				},
			},
			{
				Family: FamilyInet, Table: "filter", Name: "sub_allow",
				Rules: []Rule{{Matches: []Match{{Kind: "dport", Op: "eq", Values: []string{"7777"}}}, Verdict: VerdictAccept}},
			},
			{
				Family: FamilyInet, Table: "filter", Name: "sub_drop",
				Rules: []Rule{{Verdict: VerdictDrop}},
			},
		},
	}
	socksDeep := []domain.Socket{
		{ID: "d1", Protocol: "tcp", Address: "0.0.0.0", Port: 7777, State: "listening", Owners: []string{"p1"}},
		{ID: "d2", Protocol: "tcp", Address: "0.0.0.0", Port: 8005, State: "listening", Namespace: "net:[9]"},
		{ID: "d3", Protocol: "tcp", Address: "0.0.0.0", Port: 9001, State: "listening", Namespace: "net:[9]"},
		{ID: "d4", Protocol: "udp", Address: "0.0.0.0", Port: 5353, State: "listening", Namespace: "net:[9]"},
	}
	procsDeep := []domain.Process{{ID: "p1", PID: 9, Name: "svc", Namespaces: map[string]string{"net": "net:[9]"}}}
	paDeep := EvaluatePolicy("net:[9]", dormantAndGoto, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, socksDeep, procsDeep)
	if !paDeep.DualStackDeny {
		t.Fatalf("expected DualStackDeny=true via goto sub_drop, got %+v", paDeep)
	}

	// Drift checks: RUNTIME_WEAKER_THAN_PERSISTENT_IPV4 + IPV6 + RUNTIME_ACTIVE_NO_PERSISTENT_CONFIG
	v4Accept := FamilyPosture{RuntimeObserved: true, Complete: true, ActiveFiltering: true, DefaultInputDeny: false}
	v6Accept := FamilyPosture{RuntimeObserved: true, Complete: true, ActiveFiltering: true, DefaultInputDeny: false}
	drifts := detectDrift(v4Accept, v6Accept, PersistentConfig{NftConfPresent: true, NftConfInputDrop: true})
	if len(drifts) < 2 {
		t.Fatalf("expected runtime weaker drift for v4 and v6, got %+v", drifts)
	}
	noPersistDrifts := detectDrift(v4Accept, v6Accept, PersistentConfig{})
	if len(noPersistDrifts) != 1 || noPersistDrifts[0].Code != "RUNTIME_ACTIVE_NO_PERSISTENT_CONFIG" {
		t.Fatalf("expected RUNTIME_ACTIVE_NO_PERSISTENT_CONFIG, got %+v", noPersistDrifts)
	}

	// Depth limit, step budget, cycle, unknown policy, invalid port specs, loopback IPv4-mapped
	steps := maxEvalSteps
	if _, _, _, u := inspectInputChain(Chain{Name: "c"}, map[string]Chain{}, 0, &steps, map[string]bool{}); u == 0 {
		t.Fatal("expected unsupported count when step budget exhausted")
	}
	steps = maxEvalSteps
	if res, _ := evalChainForPort(Chain{Name: "c"}, "ipv4", "tcp", 80, map[string]Chain{}, nil, 0, &steps, map[string]bool{}); res != "unknown" {
		t.Fatalf("expected unknown when step budget exhausted, got %q", res)
	}
	steps = 0
	if res, _ := evalChainForPort(Chain{Name: "c"}, "ipv4", "tcp", 80, map[string]Chain{}, nil, maxChainTraversalDepth+1, &steps, map[string]bool{}); res != "unknown" {
		t.Fatalf("expected unknown when depth exceeded, got %q", res)
	}
	steps = 0
	cycMap := map[string]Chain{
		chainKey("", "", FamilyInet, "t", "c1"): {Family: FamilyInet, Table: "t", Name: "c1", Rules: []Rule{{Verdict: VerdictJump, TargetChain: "c1"}}},
	}
	if res, _ := evalChainForPort(cycMap[chainKey("", "", FamilyInet, "t", "c1")], "ipv4", "tcp", 80, cycMap, nil, 0, &steps, map[string]bool{}); res != "unknown" {
		t.Fatalf("expected unknown on cycle, got %q", res)
	}
	steps = 0
	if res, _ := evalChainForPort(Chain{Table: "t", Name: "in", Policy: PolicyUnknown}, "ipv4", "tcp", 80, map[string]Chain{}, nil, 0, &steps, map[string]bool{}); res != "unknown" {
		t.Fatalf("expected unknown on PolicyUnknown, got %q", res)
	}

	if portMatchesSpec(80, "eq", "bad-range") || portMatchesSpec(80, "eq", "200-100") || portMatchesSpec(80, "eq", "abc") {
		t.Fatal("invalid port spec should return false")
	}
	if !portMatchesSpec(1025, "gt", "1024") || !portMatchesSpec(80, "other", "80") {
		t.Fatal("gt/default port spec failed")
	}
	if !isLoopbackAddr("127.0.0.5") || !isLoopbackAddr("::1") || isLoopbackAddr("192.168.1.1") || isLoopbackAddr("not-an-ip") {
		t.Fatal("isLoopbackAddr failed")
	}
	if got := appendUnique([]string{"a"}, "a"); len(got) != 1 {
		t.Fatalf("appendUnique duplicated element: %v", got)
	}

	// Additional policy & collector branch coverage:
	// 1. Base chain with PolicyAccept and zero restrictive rules -> inactive default reason
	emptyAcceptRS := Ruleset{
		Backend: "nftables", Present: true, Complete: true,
		Tables: []Table{{Family: FamilyInet, Name: "filter"}},
		Chains: []Chain{{Family: FamilyInet, Table: "filter", Name: "input", IsBase: true, Hook: HookInput, Policy: PolicyAccept}},
	}
	paEmptyAcc := EvaluatePolicy("net:[1]", emptyAcceptRS, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), PersistentConfig{}, nil, nil)
	if paEmptyAcc.IPv4.ActiveFiltering || !strings.Contains(paEmptyAcc.IPv4.Reason, "default accept") {
		t.Fatalf("expected inactive default-accept reason, got %+v", paEmptyAcc.IPv4)
	}

	// 2. inspectInputChain: step budget exceeded mid-loop, subchain broadAccept, goto break, unsupported before drop
	twoRules := Chain{
		Family: FamilyInet, Table: "filter", Name: "in", IsBase: true, Hook: HookInput, Policy: PolicyDrop,
		Rules: []Rule{
			{HasUnsupportedExpr: true, UnsupportedExprs: []string{"osf"}},
			{Verdict: VerdictDrop},
		},
	}
	steps = maxEvalSteps - 1
	if _, deny, _, u := inspectInputChain(twoRules, map[string]Chain{}, 0, &steps, map[string]bool{}); deny || u == 0 {
		t.Fatalf("expected budget cutoff in inspectInputChain loop, got deny=%v u=%d", deny, u)
	}
	steps = 0
	if _, deny, _, u := inspectInputChain(Chain{
		Family: FamilyInet, Table: "filter", Name: "in", IsBase: true, Hook: HookInput, Policy: PolicyDrop,
		Rules: []Rule{{HasUnsupportedExpr: true, UnsupportedExprs: []string{"osf"}}},
	}, map[string]Chain{}, 0, &steps, map[string]bool{}); deny || u != 1 {
		t.Fatalf("expected unsupported before default drop to withhold deny, got deny=%v u=%d", deny, u)
	}
	steps = 0
	broadSubMap := map[string]Chain{
		chainKey("", "", FamilyInet, "filter", "sub_broad"): {
			Family: FamilyInet, Table: "filter", Name: "sub_broad",
			Rules: []Rule{{Verdict: VerdictAccept}},
		},
		chainKey("", "", FamilyInet, "filter", "sub_noop"): {
			Family: FamilyInet, Table: "filter", Name: "sub_noop",
			Rules: []Rule{{Verdict: VerdictReturn}},
		},
	}
	if _, deny, broad, _ := inspectInputChain(Chain{
		Family: FamilyInet, Table: "filter", Name: "in", IsBase: true, Hook: HookInput, Policy: PolicyDrop,
		Rules: []Rule{{Verdict: VerdictJump, TargetChain: "sub_broad"}},
	}, broadSubMap, 0, &steps, map[string]bool{}); deny || !broad {
		t.Fatalf("expected subchain broadAccept to propagate, got deny=%v broad=%v", deny, broad)
	}
	steps = 0
	if _, _, _, _ = inspectInputChain(Chain{
		Family: FamilyInet, Table: "filter", Name: "in", IsBase: true, Hook: HookInput, Policy: PolicyAccept,
		Rules: []Rule{
			{Verdict: VerdictGoto, TargetChain: "sub_noop"},
			{Verdict: VerdictDrop}, // unreachable after unconditional goto
		},
	}, broadSubMap, 0, &steps, map[string]bool{}); steps != 2 {
		t.Fatalf("expected goto break before drop rule, steps=%d", steps)
	}
	if isBroadUnconditionalAccept(Rule{Verdict: VerdictDrop}) {
		t.Fatal("drop rule must not be broad unconditional accept")
	}

	// 3. evalChainForPort: step budget mid-loop, conditional accept, goto break, unknown across chains
	steps = maxEvalSteps - 1
	if res, _ := evalChainForPort(twoRules, "ipv4", "tcp", 80, map[string]Chain{}, nil, 0, &steps, map[string]bool{}); res != "unknown" {
		t.Fatalf("expected unknown on mid-loop budget, got %q", res)
	}
	steps = 0
	if res, _ := evalChainForPort(Chain{
		Family: FamilyInet, Table: "filter", Name: "in", Policy: PolicyAccept,
		Rules: []Rule{
			{Matches: []Match{{Kind: "dport", Op: "eq", Values: []string{"80"}}, {Kind: "src_addr", Op: "eq", Values: []string{"10.0.0.0/8"}}}, Verdict: VerdictAccept},
		},
	}, "ipv4", "tcp", 80, map[string]Chain{}, nil, 0, &steps, map[string]bool{}); res != "conditional" {
		t.Fatalf("expected conditional accept, got %q", res)
	}
	steps = 0
	if res, _ := evalChainForPort(Chain{
		Family: FamilyInet, Table: "filter", Name: "in", Policy: PolicyDrop,
		Rules: []Rule{
			{Verdict: VerdictGoto, TargetChain: "sub_noop"},
		},
	}, "ipv4", "tcp", 80, broadSubMap, nil, 0, &steps, map[string]bool{}); res != "blocked" {
		t.Fatalf("expected blocked after goto to policy drop, got %q", res)
	}
	// evaluateListenerAcrossChains with unknown chain verdict
	unkRS := Ruleset{
		Backend: "nftables", Present: true, Complete: true,
		Tables: []Table{{Family: FamilyInet, Name: "filter"}},
		Chains: []Chain{{Family: FamilyInet, Table: "filter", Name: "in", IsBase: true, Hook: HookInput, Policy: PolicyUnknown}},
	}
	if cls, _ := evaluateListenerAcrossChains("net:[1]", "ipv4", "tcp", "0.0.0.0", 80, unkRS, completeEmptyRuleset("iptables-legacy"), completeEmptyRuleset("ip6tables-legacy"), nil, map[string]Chain{}, nil); cls != "unknown" {
		t.Fatalf("expected unknown classification for PolicyUnknown chain, got %q", cls)
	}

	// 4. Collector with pid-based netns link, nil NFT/Legacy defaults, and incomplete listeners
	pidNSPath := strconv.Itoa(os.Getpid()) + "/ns/net"
	bDefault := (Collector{
		Proc:    richMemReader{links: map[string]string{pidNSPath: "net:[777]"}},
		Sockets: []domain.Socket{{ID: "u1", Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "LISTEN", Namespace: "net:[777]"}},
		HostID:  "h1",
		NFT:     mockNFTDumper{rs: Ruleset{Backend: "nftables", PermissionDenied: true, Error: "eperm"}},
		Legacy:  mockLegacyDumper{v4: completeEmptyRuleset("iptables-legacy"), v6: completeEmptyRuleset("ip6tables-legacy")},
	}).Collect(context.Background())
	mDef := obsMap(bDefault)
	if mDef["firewall.netns"].Value != "net:[777]" || mDef["firewall.listeners_allowed_count"].State != domain.Unknown {
		t.Fatalf("unexpected pid netns or incomplete listener facts: netns=%+v allowed=%+v", mDef["firewall.netns"], mDef["firewall.listeners_allowed_count"])
	}
}

func TestEvalChainForPortGotoTerminatesCallingChain(t *testing.T) {
	// Calling base chain has PolicyDrop, rule 1: unconditional VerdictGoto -> sub,
	// rule 2: VerdictAccept. Sub chain simply returns without accepting.
	// Per nftables/iptables semantics, unconditional goto MUST NOT return to rule 2!
	base := Chain{
		Backend: "nftables", Family: FamilyInet, Table: "filter", Name: "input",
		Hook: HookInput, Policy: PolicyDrop,
		Rules: []Rule{
			{Verdict: VerdictGoto, TargetChain: "sub"},
			{Verdict: VerdictAccept},
		},
	}
	sub := Chain{
		Backend: "nftables", Family: FamilyInet, Table: "filter", Name: "sub",
		Rules: []Rule{{Verdict: VerdictReturn}},
	}
	cm := map[string]Chain{
		chainKey(base.Backend, base.NetNS, base.Family, base.Table, base.Name): base,
		chainKey(sub.Backend, sub.NetNS, sub.Family, sub.Table, sub.Name):      sub,
	}
	steps := 0
	verdict, _ := evalChainForPort(base, "ipv4", "tcp", 22, cm, nil, 0, &steps, map[string]bool{})
	if verdict != "blocked" {
		t.Fatalf("unconditional VerdictGoto must terminate calling chain and apply base default drop (blocked), got %q", verdict)
	}
}
