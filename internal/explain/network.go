package explain

import (
	"slices"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

// Network explains device and cross-asset results. It names assets only by the
// label the chosen disclosure boundary allows, and shows only typed evidence.
type Network struct {
	env    netsec.Environment
	labels map[string]string
	assets map[string]netsec.Asset
}

// NewNetwork indexes an environment for one disclosure boundary.
func NewNetwork(env netsec.Environment, opt netsec.ExportOptions) *Network {
	n := &Network{env: env, labels: netsec.ViewLabels(env, opt), assets: make(map[string]netsec.Asset, len(env.Assets))}
	for _, a := range env.Assets {
		n.assets[a.ID] = a
	}
	// Reason text comes from the export allowlist, never from an import.
	shared := netsec.ExportEnvironment(env, opt)
	reasons := map[string]string{}
	for _, r := range shared.DeviceResults {
		reasons[r.AssetID+" "+r.ControlID] = r.Reason
	}
	for _, r := range shared.CrossAssetResults {
		reasons[r.ControlID] = r.Reason
	}
	n.env.DeviceResults = slices.Clone(env.DeviceResults)
	for i, r := range n.env.DeviceResults {
		n.env.DeviceResults[i].Reason = reasons[n.Label(r.AssetID)+" "+r.ControlID]
	}
	n.env.CrossAssetResults = slices.Clone(env.CrossAssetResults)
	for i, r := range n.env.CrossAssetResults {
		n.env.CrossAssetResults[i].Reason = reasons[r.ControlID]
	}
	return n
}

// ResultsFor lists the device and cross-asset results that name the asset with
// this view label.
func (n *Network) ResultsFor(label string) (device, cross []int) {
	for i, r := range n.env.DeviceResults {
		if n.Label(r.AssetID) == label {
			device = append(device, i)
		}
	}
	for i, r := range n.env.CrossAssetResults {
		if slices.ContainsFunc(r.AssetIDs, func(id string) bool { return n.Label(id) == label }) {
			cross = append(cross, i)
		}
	}
	return device, cross
}

// CrossResults lists every cross-asset result, including those naming no asset.
func (n *Network) CrossResults() []int {
	out := make([]int, len(n.env.CrossAssetResults))
	for i := range out {
		out[i] = i
	}
	return out
}

// Label returns the displayable name of an asset.
func (n *Network) Label(assetID string) string {
	if l := n.labels[assetID]; l != "" {
		return l
	}
	return "redacted-identity"
}

// Device explains one device control result for the asset at index i of
// env.DeviceResults.
func (n *Network) Device(i int) (Detail, bool) {
	if i < 0 || i >= len(n.env.DeviceResults) {
		return Detail{}, false
	}
	res := n.env.DeviceResults[i]
	var spec controlspec.DeviceControlSpec
	for _, s := range controlspec.NetworkDeviceControls {
		if s.ID == res.ControlID {
			spec = s
			break
		}
	}
	if spec.ID == "" {
		return Detail{}, false
	}
	asset := n.assets[res.AssetID]
	label := n.Label(res.AssetID)
	mech, _ := mechanismFor(spec.Domain)
	d := Detail{
		Subject: label + " " + spec.ID, RuleID: spec.ID, Title: spec.Title, Status: string(res.Status),
		Severity: spec.Severity, Expected: spec.EvidenceKey + " = " + spec.Want, Observed: n.env.GeneratedAt,
		References: nonEmpty(spec.Ref),
		Strategy:   Strategy{Evaluation: spec.EvidenceKey + " = " + spec.Want, Source: "device_evidence", Mechanism: mech.name, Remediation: "device_console", Graph: "device-decision"},
	}
	cited := map[string]bool{}
	for _, id := range res.EvidenceIDs {
		cited[id] = true
	}
	var newest *domain.EvidenceRecord
	for k := range asset.Evidence {
		r := asset.Evidence[k]
		if r.Key != spec.EvidenceKey || len(d.Facts) >= maxFacts {
			continue
		}
		value := ""
		switch {
		case r.Boolean != nil:
			value = strconv.FormatBool(*r.Boolean)
		case r.Count != nil:
			value = strconv.FormatUint(uint64(*r.Count), 10)
		}
		note := "Collected " + stamp(r.CollectedAt) + ", valid until " + stamp(r.ExpiresAt) + ", verification " + strings.ToLower(string(r.Verification)) + "."
		kind := Observed
		if !cited[r.ID] {
			kind = Unavailable
			note += " Not used for the decision."
		}
		d.Facts = append(d.Facts, Fact{EvidenceID: r.ID, Key: r.Key, Label: labelOf(r.Key), Value: value, Kind: kind, Layer: "configured", Source: string(r.Source), Collector: r.CollectorID, At: r.CollectedAt, Note: note})
		if newest == nil || r.CollectedAt.After(newest.CollectedAt) {
			newest = &asset.Evidence[k]
		}
	}
	basis := "verified device evidence"
	if len(d.Facts) == 0 {
		if claim := asset.DeviceEvidence[spec.EvidenceKey]; claim != "" {
			basis = "unverified import claim"
			d.Facts = append(d.Facts, Fact{Key: spec.EvidenceKey, Label: labelOf(spec.EvidenceKey), Value: "claimed, not verified", Kind: Unavailable, Layer: "configured", Source: "import", Note: "An informational claim cannot decide a control."})
		} else {
			basis = "inventory only"
			d.Facts = append(d.Facts, Fact{Key: spec.EvidenceKey, Label: labelOf(spec.EvidenceKey), Value: "not collected", Kind: Unavailable, Layer: "inventory", Note: "Passive inventory can show that a device exists. It does not show this setting."})
		}
	}
	setting := spec.EvidenceKey
	var evidence []string
	observed := d.Facts[0]
	for _, f := range d.Facts {
		if f.Kind == Observed {
			observed = f
			evidence = append(evidence, f.EvidenceID)
		}
	}
	d.Steps = []Step{{Text: "Asset " + label + " is class " + string(asset.Class) + ", so this rule applies."}}
	for _, f := range d.Facts {
		d.Steps = append(d.Steps, Step{Text: "Read " + f.Key + " = " + f.Value + " (" + basis + "). " + f.Note, Evidence: ids(f)})
	}
	d.Steps = append(d.Steps, Step{Text: "Compare: " + setting + " must be " + spec.Want + ". Recorded result: " + string(res.Status) + ". " + clip(res.Reason), Evidence: evidence})

	b := newBuilder()
	rule := b.node("rule", "Requirement: "+setting+" = "+spec.Want)
	node := b.node("setting", label+": "+setting+" = "+observed.Value)
	switch res.Status {
	case domain.ControlFail:
		d.Lead = label + " reports " + setting + " = " + observed.Value + " in " + basis + ". This rule requires " + spec.Want + "."
		b.edge(Edge{From: node, To: rule, Verb: "does not meet", State: EdgeDerived, Reason: "Configured state differs from the requirement.", Evidence: evidence, Basis: basis})
		weak := b.node("weakened", "Weakened: "+mech.weakened)
		b.edge(Edge{From: rule, To: weak, Verb: "leaves weaker", State: EdgeDerived, Reason: "That protection is what the requirement provides.", Evidence: evidence, Basis: "rule definition"})
		b.edge(Edge{From: weak, To: b.node("target", "At stake: "+mech.target), Verb: "could expose", State: EdgeConditional, Reason: "Needs: " + mech.access + " Reachability was not tested.", Basis: "not tested"})
		d.Risk = Risk{Access: mech.access, Weakened: mech.weakened, Target: mech.target, Consequence: mech.consequence,
			Conditions: []string{"The setting reflects the running configuration.", "A client can reach the affected service from an untrusted position."},
			Unknowns:   []Gap{{Missing: "Network reachability and authentication strength for " + label + ".", Effect: "A configured setting is not proof of exposure.", Resolve: "Review upstream filtering and the device's access list."}}}
		d.Fix = Fix{Owner: "The administrator of " + label + ".", Privilege: "Device administrator.", Target: setting + " on " + label,
			Check:    []string{"Read " + labelOf(setting) + " in the device's management console."},
			Confirm:  "The console should show the same value as the evidence. If it differs, collect fresh evidence before changing anything.",
			Change:   []string{spec.Remediation},
			Effects:  "Management sessions that depend on the current setting can be cut off. Keep a working second path.",
			Backup:   "Export the device configuration first.",
			Rollback: "Restore the exported configuration or set " + setting + " back to " + observed.Value + ".",
			Verify:   []string{"Collect new authorized evidence; " + setting + " should be " + spec.Want + "."}}
	case domain.ControlPass:
		d.Lead = label + " reports " + setting + " = " + observed.Value + ", which meets the requirement. No change is needed."
		b.edge(Edge{From: node, To: rule, Verb: "meets", State: EdgeDerived, Reason: "This branch ends here.", Evidence: evidence, Basis: basis})
		d.Risk = Risk{Weakened: "Protected: " + mech.weakened, Target: mech.target, Consequence: "This says nothing about other settings or about reachability."}
		d.Fix = Fix{Verify: []string{"Evidence expires. Collect it again before relying on this result later."}}
	case domain.ControlNotApplicable, domain.ControlNotAssessed:
		d.Lead = clip(res.Reason)
		d.Graph.NoPath = "No path: the control was not evaluated for this asset."
	default:
		d.Lead = "Not decided for " + label + ": " + clip(res.Reason)
		b.edge(Edge{From: node, To: rule, Verb: "cannot be compared with", State: EdgeUnknown, Reason: clip(res.Reason), Evidence: evidence, Basis: basis})
		b.g.NoPath = "Further access cannot be established until the setting is verified."
		resolve := clip(res.Reason)
		d.Risk = Risk{Access: mech.access, Weakened: mech.weakened, Target: mech.target,
			Unknowns: []Gap{{Missing: "A current verified value of " + setting + " (" + basis + ").", Effect: "The rule cannot pass or fail.", Resolve: resolve}}}
		d.Fix = Fix{Change: []string{"Do not change anything yet. Collect authorized evidence for " + setting + " first."}, Owner: "The administrator of " + label + "."}
	}
	if d.Graph.NoPath == "" {
		d.Graph = b.g
	}
	d.Recheck = []string{"Collect fresh authorized evidence for " + label + " with the same source and scope, then run lasa network assess again. Keep the earlier output for comparison."}
	return d, true
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// Cross explains one cross-asset result at index i of env.CrossAssetResults.
func (n *Network) Cross(i int) (Detail, bool) {
	if i < 0 || i >= len(n.env.CrossAssetResults) {
		return Detail{}, false
	}
	res := n.env.CrossAssetResults[i]
	var spec controlspec.CrossAssetControlSpec
	for _, s := range controlspec.CrossAssetControls {
		if s.ID == res.ControlID {
			spec = s
			break
		}
	}
	if spec.ID == "" {
		return Detail{}, false
	}
	mech, _ := mechanismFor(spec.Domain)
	d := Detail{
		Subject: spec.ID, RuleID: spec.ID, Title: spec.Title, Status: string(res.Status), Severity: spec.Severity,
		Expected: spec.Description, Observed: n.env.GeneratedAt, References: nonEmpty(spec.Ref),
		Strategy: Strategy{Evaluation: spec.ID, Source: "topology_evidence", Mechanism: mech.name, Remediation: "boundary_policy", Graph: "relationships"},
	}
	for _, id := range res.AssetIDs {
		d.Resources.Items = append(d.Resources.Items, Resource{ID: n.Label(id), Type: "asset", Name: n.Label(id), Status: string(res.Status)})
	}
	b := newBuilder()
	relevant := netsec.RelevantConnections(n.env, spec.ID)
	var unverified, blocked, open int
	for k, rc := range relevant {
		c := rc.Connection
		if k >= maxGraphEdges {
			b.g.Truncated = true
			break
		}
		from, to := n.Label(c.SourceAssetID), n.Label(c.DestAssetID)
		state, verb := EdgeUnknown, "may connect to"
		switch {
		case !rc.Verified:
			unverified++
		case c.State == netsec.ConnBlockedByPolicy:
			state, verb = EdgeBlocked, "is blocked from"
			blocked++
		case c.State == netsec.ConnVerifiedPolicyReachable || c.State == netsec.ConnObserved:
			state, verb = EdgeObserved, "can reach"
			open++
		case c.State == netsec.ConnConfigured || c.State == netsec.ConnPotential:
			state, verb = EdgeConditional, "is configured to reach"
			open++
		}
		reference := "connection-" + strconv.Itoa(k+1)
		basis := "unverified record"
		if rc.Verified {
			basis = "verified topology record"
		}
		reason := "Direction " + orUnknown(c.Direction) + ", port " + strconv.Itoa(int(c.DestPort)) + ", authorization " + orUnknown(string(c.Authorization)) + ", isolation " + orUnknown(string(c.Isolation)) + "."
		b.edge(Edge{From: b.node("asset:"+from, from), To: b.node("asset:"+to, to), Verb: verb, State: state, Reason: reason, Evidence: []string{reference}, Basis: basis})
		kind := Observed
		if !rc.Verified {
			kind = Unavailable
		}
		d.Facts = append(d.Facts, Fact{EvidenceID: reference, Key: "connection", Label: from + " to " + to, Value: strings.ReplaceAll(string(c.State), "_", " "), Kind: kind, Layer: "configured", Source: netsecSource(c.EvidenceSource), At: c.ObservedAt, Note: reason})
		d.Steps = append(d.Steps, Step{Text: from + " " + verb + " " + to + " (" + basis + "). " + reason, Evidence: []string{reference}})
		if len(d.Facts) >= maxFacts {
			b.g.Truncated = true
			break
		}
	}
	d.Steps = append(d.Steps, Step{Text: "Considered " + plural(len(relevant), "relevant connection") + ": " + strconv.Itoa(open) + " open or configured, " + strconv.Itoa(blocked) + " blocked, " + strconv.Itoa(unverified) + " unverified. Recorded result: " + string(res.Status) + ". " + clip(res.Reason)})
	if len(relevant) == 0 {
		b.g.NoPath = "No relationship relevant to this control is recorded. A missing record is not proof that traffic is blocked."
	}
	d.Graph = b.g

	gap := Gap{Missing: "Verified policy for each direction between the segments involved.", Effect: "Unrecorded directions are neither allowed nor blocked.", Resolve: "Import a signed topology measurement covering both directions."}
	d.Risk = Risk{Access: mech.access, Weakened: mech.weakened, Target: mech.target}
	switch res.Status {
	case domain.ControlFail:
		d.Lead = spec.Title + " is not met: " + clip(res.Reason)
		d.Risk.Consequence = mech.consequence
		d.Risk.Conditions = []string{"The recorded policy is what the devices enforce.", "The destination service accepts the connecting identity."}
		if unverified > 0 || len(relevant) == 0 {
			d.Risk.Unknowns = []Gap{gap}
		}
		d.Fix = Fix{Owner: "Whoever manages the boundary between these assets.", Check: []string{"Review the rule that permits each relationship shown, at the device that enforces it."}, Confirm: "A matching allow rule confirms the finding; a deny rule that takes precedence contradicts it.", Change: []string{spec.Remediation}, Effects: "Restricting a boundary can interrupt management, backup or monitoring traffic.", Backup: "Export the current policy.", Rollback: "Restore the exported policy.", Verify: []string{"Collect new topology evidence; the relationship should be recorded as blocked."}}
	case domain.ControlPass:
		d.Lead = "The recorded evidence meets this requirement. " + clip(res.Reason)
		d.Risk = Risk{Weakened: "Protected: " + mech.weakened, Consequence: "Applies only to the relationships and time window recorded."}
		d.Fix = Fix{Verify: []string{"Collect topology evidence again when it expires."}}
	case domain.ControlNotApplicable, domain.ControlNotAssessed:
		d.Lead, d.Risk = clip(res.Reason), Risk{}
	default:
		d.Lead = "Not decided: " + clip(res.Reason)
		d.Risk.Unknowns = []Gap{gap}
		d.Fix = Fix{Change: []string{"Do not change policy on this result. Verify the relationships first."}, Owner: "Whoever manages the boundary between these assets."}
	}
	d.Recheck = []string{"Collect fresh authorized topology evidence with the same scope, then run lasa network assess again. A relationship missing from a narrower collection does not verify a fix."}
	return d, true
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return strings.ReplaceAll(s, "_", " ")
}

func netsecSource(s string) string {
	if domain.EvidenceSource(s).Valid() {
		return s
	}
	return "unverified"
}
