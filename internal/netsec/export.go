package netsec

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	redactedAddress  = "redacted-address"
	redactedHostname = "redacted-hostname"
	redactedRange    = "redacted-range"
	redactedIdentity = "redacted-identity"
	redactedMAC      = "redacted-mac"
)

// ExportOptions controls the single network export policy used by CLI, HTML,
// SARIF, SecureObs, TUI and persisted artifacts.
type ExportOptions struct {
	// IncludeTopology emits detailed addresses, connections and trust edges.
	// Credentials and authentication material remain excluded even when true.
	IncludeTopology bool
	// Interactive is the local operator view. It may show authorized topology
	// details, but secrets are still removed.
	Interactive bool
}

// Shareable reports whether the destination is an externally shareable export.
func (o ExportOptions) Shareable() bool {
	return !o.Interactive
}

// ExportEnvironment returns a deep copy with the export policy applied.
// Assessment logic must continue to use the unredacted environment.
func ExportEnvironment(env Environment, opt ExportOptions) Environment {
	out := cloneEnvironment(env)
	scrubSecrets(&out)
	if opt.Interactive || opt.IncludeTopology {
		out.TopologyRedactedDefault = false
		out.InventorySummary = SummarizeInventory(cloneAssets(out.Assets), DefaultEvidenceAge, exportNow(out))
		return out
	}
	redactTopology(&out)
	out.InventorySummary = SummarizeInventory(cloneAssets(out.Assets), DefaultEvidenceAge, exportNow(out))
	out.TopologyRedactedDefault = true
	return out
}

func exportNow(env Environment) time.Time {
	if env.GeneratedAt.IsZero() {
		return time.Now().UTC()
	}
	return env.GeneratedAt
}

// ExportImpact applies the same identity and secret policy to compromise-impact
// reports. Relationship paths remain available as defensive labels.
func ExportImpact(rep CompromiseImpactReport, env Environment, opt ExportOptions) CompromiseImpactReport {
	exported := ExportEnvironment(env, opt)
	idMap := identityMap(env, exported)
	out := rep
	out.SourceAssetID = mapIdentity(rep.SourceAssetID, idMap)
	out.Disclaimer = domain.ScrubText(rep.Disclaimer)
	if len(rep.Affected) == 0 {
		return out
	}
	affected := make([]AffectedAsset, len(rep.Affected))
	for i, a := range rep.Affected {
		a.AssetID = mapIdentity(a.AssetID, idMap)
		a.Explanation = redactText(a.Explanation, opt)
		a.DefensiveAction = domain.ScrubText(a.DefensiveAction)
		a.Containment = redactText(a.Containment, opt)
		a.Reachability = domain.ScrubText(a.Reachability)
		a.AuthStatus = domain.ScrubText(a.AuthStatus)
		if len(a.RelationshipPath) > 0 {
			path := make([]string, len(a.RelationshipPath))
			for j, p := range a.RelationshipPath {
				path[j] = mapIdentity(p, idMap)
			}
			a.RelationshipPath = path
		}
		affected[i] = a
	}
	out.Affected = affected
	return out
}

// ExportCounterfactual applies identity and secret redaction to simulation output.
func ExportCounterfactual(res CounterfactualResult, env Environment, opt ExportOptions) CounterfactualResult {
	exported := ExportEnvironment(env, opt)
	idMap := identityMap(env, exported)
	out := res
	out.Summary = redactText(res.Summary, opt)
	if len(res.AppliedChanges) == 0 {
		return out
	}
	changes := make([]CounterfactualChange, len(res.AppliedChanges))
	for i, ch := range res.AppliedChanges {
		ch.AssetID = mapIdentity(ch.AssetID, idMap)
		ch.TargetID = mapIdentity(ch.TargetID, idMap)
		ch.SegmentID = mapIdentity(ch.SegmentID, idMap)
		ch.Note = redactText(ch.Note, opt)
		changes[i] = ch
	}
	out.AppliedChanges = changes
	return out
}

func identityMap(original, exported Environment) map[string]string {
	idMap := make(map[string]string, len(original.Assets))
	for i, a := range original.Assets {
		if i < len(exported.Assets) {
			idMap[a.ID] = exported.Assets[i].ID
		}
	}
	return idMap
}

func cloneEnvironment(env Environment) Environment {
	out := env
	out.Assets = cloneAssets(env.Assets)
	out.Segments = cloneSegments(env.Segments)
	out.Connections = cloneConnections(env.Connections)
	out.Relationships = cloneRelationships(env.Relationships)
	out.DeviceResults = cloneDeviceResults(env.DeviceResults)
	out.SegmentationFindings = cloneFindings(env.SegmentationFindings)
	out.CrossAssetResults = append([]CrossAssetResult(nil), env.CrossAssetResults...)
	out.MissingVisibilityHints = append([]string(nil), env.MissingVisibilityHints...)
	out.InventorySummary = cloneInventory(env.InventorySummary)
	return out
}

func cloneAssets(in []Asset) []Asset {
	if len(in) == 0 {
		return nil
	}
	out := make([]Asset, len(in))
	for i, a := range in {
		a.Interfaces = append([]NetworkInterface(nil), a.Interfaces...)
		for j := range a.Interfaces {
			a.Interfaces[j].Addresses = append([]string(nil), a.Interfaces[j].Addresses...)
		}
		a.Segments = append([]string(nil), a.Segments...)
		a.ObservedAddresses = append([]string(nil), a.ObservedAddresses...)
		a.Conflicts = append([]string(nil), a.Conflicts...)
		a.Tags = append([]string(nil), a.Tags...)
		a.Evidence = append([]domain.EvidenceRecord(nil), a.Evidence...)
		if a.DeviceEvidence != nil {
			cp := make(map[string]string, len(a.DeviceEvidence))
			for k, v := range a.DeviceEvidence {
				cp[k] = v
			}
			a.DeviceEvidence = cp
		}
		if a.PostureSummary != nil {
			p := *a.PostureSummary
			a.PostureSummary = &p
		}
		out[i] = a
	}
	return out
}

func cloneSegments(in []NetworkSegment) []NetworkSegment {
	if len(in) == 0 {
		return nil
	}
	out := make([]NetworkSegment, len(in))
	for i, s := range in {
		s.PolicyRefs = append([]string(nil), s.PolicyRefs...)
		out[i] = s
	}
	return out
}

func cloneConnections(in []ConnectionRecord) []ConnectionRecord {
	if len(in) == 0 {
		return nil
	}
	out := make([]ConnectionRecord, len(in))
	for i, c := range in {
		c.Notes = append([]string(nil), c.Notes...)
		if c.Evidence != nil {
			ev := *c.Evidence
			c.Evidence = &ev
		}
		out[i] = c
	}
	return out
}

func cloneRelationships(in []TrustRelationship) []TrustRelationship {
	if len(in) == 0 {
		return nil
	}
	out := make([]TrustRelationship, len(in))
	for i, r := range in {
		if r.Evidence != nil {
			ev := *r.Evidence
			r.Evidence = &ev
		}
		out[i] = r
	}
	return out
}

func cloneDeviceResults(in []DeviceControlResult) []DeviceControlResult {
	if len(in) == 0 {
		return nil
	}
	out := make([]DeviceControlResult, len(in))
	for i, r := range in {
		r.EvidenceIDs = append([]string(nil), r.EvidenceIDs...)
		out[i] = r
	}
	return out
}

func cloneFindings(in []SegmentationFinding) []SegmentationFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]SegmentationFinding, len(in))
	for i, f := range in {
		f.AssetIDs = append([]string(nil), f.AssetIDs...)
		f.SegmentIDs = append([]string(nil), f.SegmentIDs...)
		out[i] = f
	}
	return out
}

func cloneInventory(in InventorySummary) InventorySummary {
	out := in
	if in.ByClass != nil {
		out.ByClass = make(map[AssetClass]int, len(in.ByClass))
		for k, v := range in.ByClass {
			out.ByClass[k] = v
		}
	}
	if in.ByEnrollment != nil {
		out.ByEnrollment = make(map[EnrollmentStatus]int, len(in.ByEnrollment))
		for k, v := range in.ByEnrollment {
			out.ByEnrollment[k] = v
		}
	}
	if in.ByClassification != nil {
		out.ByClassification = make(map[ClassificationState]int, len(in.ByClassification))
		for k, v := range in.ByClassification {
			out.ByClassification[k] = v
		}
	}
	if len(in.Conflicts) > 0 {
		out.Conflicts = make([]IdentityConflict, len(in.Conflicts))
		for i, c := range in.Conflicts {
			c.AssetIDs = append([]string(nil), c.AssetIDs...)
			out.Conflicts[i] = c
		}
	}
	return out
}

func scrubSecrets(env *Environment) {
	env.Scope = domain.ScrubText(env.Scope)
	for i := range env.Assets {
		a := &env.Assets[i]
		a.Hostname = domain.ScrubText(a.Hostname)
		a.Vendor = domain.ScrubText(a.Vendor)
		a.Model = domain.ScrubText(a.Model)
		a.EvidenceSource = domain.ScrubText(a.EvidenceSource)
		for k, v := range a.DeviceEvidence {
			if domain.IsSensitiveKey(k) || domain.ContainsSensitivePattern(v) {
				a.DeviceEvidence[k] = domain.RedactedValue
			} else {
				a.DeviceEvidence[k] = domain.ScrubText(v)
			}
		}
		for j := range a.Evidence {
			a.Evidence[j].Limitations = scrubStrings(a.Evidence[j].Limitations)
		}
	}
	for i := range env.Connections {
		env.Connections[i].Notes = scrubStrings(env.Connections[i].Notes)
		env.Connections[i].EvidenceSource = domain.ScrubText(env.Connections[i].EvidenceSource)
	}
	for i := range env.Relationships {
		env.Relationships[i].MitigationNote = domain.ScrubText(env.Relationships[i].MitigationNote)
		env.Relationships[i].EvidenceSource = domain.ScrubText(env.Relationships[i].EvidenceSource)
	}
	for i := range env.DeviceResults {
		env.DeviceResults[i].Reason = domain.ScrubText(env.DeviceResults[i].Reason)
		env.DeviceResults[i].Evidence = domain.ScrubText(env.DeviceResults[i].Evidence)
		env.DeviceResults[i].Remediation = domain.ScrubText(env.DeviceResults[i].Remediation)
	}
	for i := range env.SegmentationFindings {
		env.SegmentationFindings[i].Title = domain.ScrubText(env.SegmentationFindings[i].Title)
		env.SegmentationFindings[i].Detail = domain.ScrubText(env.SegmentationFindings[i].Detail)
		env.SegmentationFindings[i].Remediation = domain.ScrubText(env.SegmentationFindings[i].Remediation)
		env.SegmentationFindings[i].Evidence = domain.ScrubText(env.SegmentationFindings[i].Evidence)
	}
	env.MissingVisibilityHints = scrubStrings(env.MissingVisibilityHints)
	for i := range env.InventorySummary.Conflicts {
		env.InventorySummary.Conflicts[i].Detail = domain.ScrubText(env.InventorySummary.Conflicts[i].Detail)
		env.InventorySummary.Conflicts[i].Value = domain.ScrubText(env.InventorySummary.Conflicts[i].Value)
	}
}

func redactTopology(env *Environment) {
	tokens := replaceTokensSorted(sensitiveTokens(*env))
	idMap := make(map[string]string, len(env.Assets))
	redactedN := 0
	for i := range env.Assets {
		a := &env.Assets[i]
		orig := a.ID
		a.ID = redactIdentifier(a.ID)
		if a.ID != orig && a.ID == redactedIdentity {
			redactedN++
			a.ID = fmt.Sprintf("%s-%d", redactedIdentity, redactedN)
		}
		idMap[orig] = a.ID
		a.StableHostID = redactOptionalIdentity(a.StableHostID)
		a.BootID = redactOptionalIdentity(a.BootID)
		a.Hostname = redactHostname(a.Hostname)
		a.ManagedBy = redactOptionalIdentity(a.ManagedBy)
		a.HostedBy = redactOptionalIdentity(a.HostedBy)
		a.Owner = redactOptionalIdentity(a.Owner)
		a.ObservedAddresses = redactAddresses(a.ObservedAddresses)
		for j := range a.Interfaces {
			a.Interfaces[j].Addresses = redactAddresses(a.Interfaces[j].Addresses)
			if a.Interfaces[j].MAC != "" {
				a.Interfaces[j].MAC = redactedMAC
			}
			a.Interfaces[j].Name = redactIdentifier(a.Interfaces[j].Name)
		}
		a.Conflicts = replaceTokens(scrubStrings(a.Conflicts), tokens)
		for k, v := range a.DeviceEvidence {
			a.DeviceEvidence[k] = replaceTokenString(redactText(v, ExportOptions{}), tokens)
		}
	}
	for i := range env.Segments {
		env.Segments[i].CIDR = redactCIDR(env.Segments[i].CIDR)
		env.Segments[i].Name = redactHostname(env.Segments[i].Name)
	}
	env.Connections = nil
	env.Relationships = nil
	for i := range env.DeviceResults {
		env.DeviceResults[i].AssetID = mapIdentity(env.DeviceResults[i].AssetID, idMap)
		env.DeviceResults[i].Evidence = replaceTokenString(redactText(env.DeviceResults[i].Evidence, ExportOptions{}), tokens)
		env.DeviceResults[i].Reason = replaceTokenString(redactText(env.DeviceResults[i].Reason, ExportOptions{}), tokens)
	}
	for i := range env.SegmentationFindings {
		f := &env.SegmentationFindings[i]
		f.Detail = replaceTokenString(redactText(f.Detail, ExportOptions{}), tokens)
		f.Evidence = replaceTokenString(redactText(f.Evidence, ExportOptions{}), tokens)
		f.Title = replaceTokenString(f.Title, tokens)
		for j, id := range f.AssetIDs {
			f.AssetIDs[j] = mapIdentity(id, idMap)
		}
	}
	env.MissingVisibilityHints = replaceTokens(env.MissingVisibilityHints, tokens)
	env.Scope = replaceTokenString(env.Scope, tokens)
}

func scrubStrings(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = domain.ScrubText(s)
	}
	return out
}

func redactAddresses(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, 0, len(in))
	for _, addr := range in {
		if strings.TrimSpace(addr) == "" {
			continue
		}
		out = append(out, redactedAddress)
	}
	return out
}

func redactCIDR(cidr string) string {
	if strings.TrimSpace(cidr) == "" {
		return ""
	}
	return redactedRange
}

func redactHostname(name string) string {
	if strings.TrimSpace(name) == "" {
		return name
	}
	return redactedHostname
}

func redactOptionalIdentity(id string) string {
	if strings.TrimSpace(id) == "" {
		return id
	}
	return redactedIdentity
}

func redactIdentifier(id string) string {
	if id == "" {
		return id
	}
	if identifierSensitive(id) {
		return redactedIdentity
	}
	return id
}

func mapIdentity(id string, idMap map[string]string) string {
	if id == "" {
		return id
	}
	if mapped, ok := idMap[id]; ok {
		return mapped
	}
	return redactIdentifier(id)
}

func redactText(s string, opt ExportOptions) string {
	s = domain.ScrubText(s)
	if opt.Interactive || opt.IncludeTopology {
		return s
	}
	fields := strings.Fields(s)
	for i, f := range fields {
		trim := strings.Trim(f, ".,;:()[]")
		switch {
		case sensitiveAddress(trim) || looksLikeMAC(trim):
			fields[i] = strings.ReplaceAll(f, trim, redactedAddress)
		case strings.Contains(trim, "/") && (sensitiveAddress(trim) || addressHost(trim) != trim):
			fields[i] = strings.ReplaceAll(f, trim, redactedRange)
		case looksInternalHostname(trim):
			fields[i] = strings.ReplaceAll(f, trim, redactedHostname)
		}
	}
	return strings.Join(fields, " ")
}

func looksInternalHostname(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || !strings.Contains(s, ".") || sensitiveAddress(s) {
		return false
	}
	for _, suffix := range []string{".lan", ".local", ".internal", ".corp", ".home", ".intranet", ".localhost"} {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}

func sensitiveTokens(env Environment) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, a := range env.Assets {
		add(a.Hostname)
		add(a.StableHostID)
		add(a.BootID)
		add(a.ManagedBy)
		add(a.HostedBy)
		add(a.Owner)
		if identifierSensitive(a.ID) {
			add(a.ID)
			if mac := colonlessMACValue(a.ID); mac != "" {
				add(mac)
			}
		}
		for _, addr := range a.ObservedAddresses {
			add(addr)
			add(addressHost(addr))
		}
		for _, iface := range a.Interfaces {
			add(iface.MAC)
			if mac := normalizeExportMAC(iface.MAC); mac != "" {
				add(mac)
			}
			for _, addr := range iface.Addresses {
				add(addr)
				add(addressHost(addr))
			}
		}
	}
	for _, s := range env.Segments {
		if looksInternalHostname(s.Name) || sensitiveAddress(s.Name) {
			add(s.Name)
		}
		add(s.CIDR)
	}
	return out
}

func replaceTokens(in []string, tokens []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = replaceTokenString(s, tokens)
	}
	return out
}

func replaceTokensSorted(tokens []string) []string {
	out := append([]string(nil), tokens...)
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

func replaceTokenString(s string, tokens []string) string {
	for _, tok := range tokens {
		if tok == "" || !strings.Contains(s, tok) {
			continue
		}
		repl := redactedIdentity
		switch {
		case identifierSensitive(tok):
			repl = redactedIdentity
		case sensitiveAddress(tok):
			repl = redactedAddress
		case looksLikeMAC(tok):
			repl = redactedMAC
		case strings.Contains(tok, "/") && addressHost(tok) != tok:
			repl = redactedRange
		case looksInternalHostname(tok) || strings.Contains(tok, "."):
			repl = redactedHostname
		}
		s = strings.ReplaceAll(s, tok, repl)
	}
	return s
}

func sensitiveAddress(s string) bool {
	host := addressHost(s)
	ip := net.ParseIP(host)
	if ip == nil {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return sensitiveIP(addr)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return sensitiveIP(addr.Unmap())
}

func sensitiveIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		a := addr.As4()
		// Carrier-grade NAT 100.64.0.0/10 is an internal range, not a public identity.
		if a[0] == 100 && a[1] >= 64 && a[1] <= 127 {
			return true
		}
		if a == [4]byte{255, 255, 255, 255} {
			return true
		}
	}
	return false
}

func looksLikeMAC(s string) bool {
	hw, err := net.ParseMAC(s)
	return err == nil && len(hw) >= 6
}

func addressHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	if host, _, ok := strings.Cut(s, "/"); ok && net.ParseIP(host) != nil {
		return host
	}
	return s
}

func identifierSensitive(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	if strings.HasPrefix(strings.ToLower(id), "neigh:") {
		return true
	}
	if sensitiveAddress(id) || looksLikeMAC(id) || colonlessMAC(id) || containsIPv4(id) {
		return true
	}
	body := id
	if strings.HasPrefix(strings.ToLower(id), "neigh:") {
		body = id[len("neigh:"):]
	}
	if sensitiveAddress(body) || looksLikeMAC(body) || colonlessMAC(body) {
		return true
	}
	restored := strings.ReplaceAll(body, "-", ":")
	host, _, _ := strings.Cut(restored, "%")
	return sensitiveAddress(host) || sensitiveAddress(restored)
}

func colonlessMAC(s string) bool {
	return colonlessMACValue(s) != ""
}

func colonlessMACValue(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "neigh:") {
		s = s[len("neigh:"):]
	}
	if len(s) != 12 {
		return ""
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return ""
		}
	}
	return strings.ToLower(s)
}

func normalizeExportMAC(mac string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) < 6 {
		return ""
	}
	return strings.ReplaceAll(strings.ToLower(hw.String()), ":", "")
}

func containsIPv4(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		j := i
		dots := 0
		for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == '.') {
			if s[j] == '.' {
				dots++
			}
			j++
		}
		if dots == 3 && sensitiveAddress(s[i:j]) {
			return true
		}
		i = j
	}
	return false
}

// SensitiveShareableToken reports whether a token is redacted from default exports.
func SensitiveShareableToken(s string) bool {
	return sensitiveAddress(s) || looksLikeMAC(s) || identifierSensitive(s)
}
