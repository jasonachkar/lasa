package explain

import (
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// Narrow refinements for controls whose conditions the shared mechanism cannot
// express. Each one reads only facts already recorded in the report.
var overrides = map[string]func(*Service, domain.ControlResult, *Detail){
	"LASA-MACOS-STOR-004":  explainKeyDestruction,
	"LASA-LNX-SSH-0327":    explainEmptyPasswords,
	"LASA-LNX-CFG-0498":    explainRedisAuthentication,
	"LASA-WIN-V4-POL-0571": explainLAPSLength,
	"LASA-WIN-INT-001":     explainSystemSignatures,
}

// hostValue returns the recorded host observation for a key.
func (s *Service) hostValue(key string) (domain.Observation, bool) {
	for _, o := range s.snap.Observations {
		if o.Key == key && o.State == domain.Observed && (o.Subject == "" || o.Subject == s.snap.Host.ID) {
			return o, true
		}
	}
	return domain.Observation{}, false
}

var pmsetFlags = map[string]string{"power-profile:ac_power": "-c", "power-profile:battery_power": "-b", "power-profile:ups_power": "-u", "power-profile:all_power_sources": "-a"}

func profilePhrase(name string) string {
	switch name {
	case "AC Power":
		return "AC profile"
	case "Battery Power":
		return "battery profile"
	case "UPS Power":
		return "UPS profile"
	}
	return "setting for all power sources"
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func explainKeyDestruction(s *Service, r domain.ControlResult, d *Detail) {
	var failing, passing, open []Resource
	for _, res := range d.Resources.Items {
		switch domain.ControlStatus(res.Status) {
		case domain.ControlFail:
			failing = append(failing, res)
		case domain.ControlPass:
			passing = append(passing, res)
		case domain.ControlUnknown, domain.ControlError:
			open = append(open, res)
		}
	}
	if len(d.Resources.Items) == 0 {
		return
	}
	list := func(items []Resource) string {
		var parts []string
		for _, res := range items {
			parts = append(parts, "the "+profilePhrase(res.Name))
		}
		return strings.Join(parts, " and ")
	}
	scope := "the active profile"
	switch n := len(d.Resources.Items); {
	case n == 2:
		scope = "both active profiles"
	case n > 2:
		scope = "all " + strconv.Itoa(n) + " active profiles"
	}
	if len(failing) > 0 {
		verb := " has "
		if len(failing) > 1 {
			verb = " have "
		}
		text := capitalize(list(failing)) + verb + "key destruction set to 0. This baseline requires 1 on " + scope + "."
		if len(passing) > 0 {
			verb = " already meets "
			if len(passing) > 1 {
				verb = " already meet "
			}
			text += " " + capitalize(list(passing)) + verb + "that requirement."
		}
		if len(open) > 0 {
			verb = " is"
			if len(open) > 1 {
				verb = " are"
			}
			text += " " + capitalize(list(open)) + verb + " not established."
		}
		d.Lead = text
	}

	encryption, encrypted := s.hostValue("macos.storage.filevault.enabled")
	arch, _ := s.hostValue("macos.platform.arch")
	t2, hasT2 := s.hostValue("macos.platform.t2.secure_boot")
	hardware, hardwareState := "LASA did not establish this Mac's key protection hardware.", EdgeUnknown
	var hardwareEvidence []string
	switch {
	case arch.Value == "arm64":
		hardware = "This is an Apple silicon Mac. Volume keys are protected by the Secure Enclave, and LASA has no evidence that standby leaves them accessible."
		hardwareEvidence = []string{arch.ID}
	case hasT2 && !strings.Contains(t2.Value, "not_applicable"):
		hardware = "This Intel Mac reports a T2 chip. Volume keys are protected by its Secure Enclave."
		hardwareEvidence = []string{t2.ID}
	case arch.Value != "":
		hardware = "This is an Intel Mac and LASA did not establish whether it has a T2 chip."
		hardwareEvidence = []string{arch.ID}
	}
	if len(failing) == 0 {
		return
	}

	// Standby disabled on every failing profile removes the triggering event.
	var standbyEvidence []string
	standbyOff := true
	for _, res := range failing {
		o, ok := s.hostValue("macos.storage.pmset.standby_enabled.profile." + strings.TrimPrefix(res.ID, "power-profile:"))
		if !ok || o.Value != "false" {
			standbyOff = false
			break
		}
		standbyEvidence = append(standbyEvidence, o.ID)
	}

	d.Risk.Access = accessPhysical
	d.Risk.Weakened = "macOS is not told to discard the FileVault key when " + list(failing) + " enters standby."
	d.Risk.Target = "The FileVault-protected volume on this Mac."
	d.Risk.Consequence = "Only if the Mac is taken while in standby and its hardware leaves key material accessible could the retained key matter. This setting alone does not show that keys are in accessible memory, that DMA access exists or that files can be recovered."
	d.Risk.Conditions = []string{"Someone has physical possession of the Mac.", "The Mac actually enters standby on the affected power source.", hardware, "Internal and removable volumes are protected differently; this rule says nothing about removable media."}
	d.Risk.Mitigations = nil
	if encrypted && encryption.Value == "true" {
		d.Risk.Mitigations = append(d.Risk.Mitigations, "FileVault is on.")
	}
	if standbyOff {
		d.Risk.Mitigations = append(d.Risk.Mitigations, "Standby is turned off for every affected profile.")
	}
	gaps := []Gap{{Missing: "Whether keys remain accessible during standby on this hardware.", Effect: "Data exposure cannot be inferred from the setting.", Resolve: "Check Apple's platform security guidance for this exact model and macOS build."}}
	if !encrypted {
		gaps = append(gaps, Gap{Missing: "FileVault state was not observed.", Effect: "It is not known whether there is a FileVault key to retain.", Resolve: "Run fdesetup status."})
	} else if encryption.Value != "true" {
		gaps = append(gaps, Gap{Missing: "FileVault is reported off.", Effect: "There is no FileVault key to retain. The unencrypted volume is a separate and larger problem.", Resolve: "Review LASA-MACOS-STOR-001."})
	}
	for _, g := range d.Risk.Unknowns {
		if !strings.HasPrefix(g.Missing, "LASA did not read protected data") {
			gaps = append(gaps, g)
		}
	}
	d.Risk.Unknowns = gaps

	b := newBuilder()
	deviation := b.node("deviation", "Key not set to be discarded on standby")
	for _, res := range failing {
		var source string
		for _, f := range d.Facts {
			if len(res.Evidence) > 0 && f.EvidenceID == res.Evidence[0] {
				source = f.Source
			}
		}
		profile := b.node("profile:"+res.ID, res.Name+" (DestroyFVKeyOnStandby = 0)")
		if source != "" {
			b.edge(Edge{From: b.node("source:"+source, source), To: profile, Verb: "records", State: EdgeObserved, Reason: "Winning preference source for this profile.", Evidence: res.Evidence, Basis: "observed configuration"})
		}
		b.edge(Edge{From: profile, To: deviation, Verb: "does not meet the requirement", State: EdgeDerived, Reason: "The rule requires 1 on every active profile.", Evidence: res.Evidence, Basis: "rule evaluation"})
	}
	standby := b.node("standby", "Mac is in standby")
	if standbyOff {
		b.edge(Edge{From: b.node("standby-off", "Standby turned off"), To: standby, Verb: "prevents", State: EdgeBlocked, Reason: "Standby is off for every affected profile.", Evidence: standbyEvidence, Basis: "observed configuration"})
	}
	b.edge(Edge{From: deviation, To: standby, Verb: "matters only when", State: EdgeConditional, Reason: "LASA did not observe actual standby behavior.", Basis: "not observed"})
	possession := b.node("possession", "Someone holds the Mac")
	b.edge(Edge{From: standby, To: possession, Verb: "and only if", State: EdgeConditional, Reason: "Physical possession is a separate condition.", Basis: "not observed"})
	b.edge(Edge{From: possession, To: b.node("keys", "Key material is accessible"), Verb: "cannot be shown to reach", State: hardwareState, Reason: hardware, Evidence: hardwareEvidence, Basis: "hardware protection not tested"})
	b.g.NoPath = "LASA cannot establish access to keys or files from this setting."
	d.Graph = b.g
	d.Strategy.Graph = "profile-conditions"

	commands, rollback := []string{}, []string{}
	managed := false
	for _, res := range failing {
		for _, f := range d.Facts {
			if len(res.Evidence) > 0 && f.EvidenceID == res.Evidence[0] && strings.Contains(strings.ToLower(f.Source), "/managed preferences/") {
				managed = true
			}
		}
		if flag := pmsetFlags[res.ID]; flag != "" {
			commands = append(commands, "sudo pmset "+flag+" destroyfvkeyonstandby 1")
			rollback = append(rollback, "sudo pmset "+flag+" destroyfvkeyonstandby 0")
		}
	}
	d.Fix.Check = []string{"pmset -g custom"}
	d.Fix.Confirm = "LASA read preference files, not pmset. Compare destroyfvkeyonstandby under " + list(failing) + ": 0 confirms the finding, 1 contradicts it. If the line is absent, pmset is not reporting the setting on this Mac."
	d.Fix.Privilege = "Administrator to change."
	d.Fix.Target = "DestroyFVKeyOnStandby for " + list(failing) + " only"
	if managed {
		d.Fix.Owner = "A management profile sets this value. Ask its owner to change the MDM power settings; a local pmset change is overridden."
		d.Fix.Change = []string{"Change the power setting in the managing MDM profile and push it to this Mac."}
		d.Fix.Rollback = "Restore the previous MDM payload."
	} else {
		d.Fix.Owner = "Local power settings. No managing profile was seen for this value; confirm none is assigned before changing it."
		d.Fix.Change = append([]string{"Set only the failing power source:"}, commands...)
		d.Fix.Rollback = "Restore the previous value: " + strings.Join(rollback, "; ") + "."
	}
	d.Fix.Backup = "Save the output of pmset -g custom."
	d.Fix.Effects = "Waking from standby will require the FileVault password, and remote wake workflows can stop working."
	d.Fix.Reload = "Takes effect without a restart."
	d.Fix.Verify = []string{"pmset -g custom", "Expected: destroyfvkeyonstandby 1 under " + list(failing) + ".", "Then reassess so LASA rereads the preference files."}
}

func explainEmptyPasswords(s *Service, r domain.ControlResult, d *Detail) {
	if r.Status != domain.ControlFail {
		return
	}
	d.Risk.Access = "Network connectivity to the SSH service and knowledge of an account name whose password is empty."
	d.Risk.Conditions = []string{"The SSH server is running and reachable from the client.", "An account allowed to log in over SSH has an empty password.", "PAM and any Match block in effect do not refuse the login."}
	d.Risk.Consequence = "An account with an empty password could be entered over SSH without a secret. Whether such an account exists is not established."
	d.Risk.Unknowns = []Gap{
		{Missing: "Whether any account has an empty password.", Effect: "The setting alone grants no access.", Resolve: "An administrator can run: sudo passwd -S -a, and look for the NP status."},
		{Missing: "Whether the SSH service is reachable from an untrusted network.", Effect: "Exposure cannot be ranked.", Resolve: "Review firewall rules and network placement."},
	}
	b := newBuilder()
	*b = builder{g: s.graph(r, *d, mechanism{}), nodes: map[string]bool{}, edges: map[string]bool{}}
	b.g.NoPath = ""
	for _, n := range b.g.Nodes {
		b.nodes[n.ID] = true
	}
	accepts := b.node("accepts", "Server permits empty passwords")
	b.edge(Edge{From: "rule", To: accepts, Verb: "unmet, so", State: EdgeDerived, Reason: "PermitEmptyPasswords is not no.", Evidence: r.Evidence, Basis: "configured state"})
	reach := b.node("reach", "A client can reach the SSH service")
	listening, listeningState := "Listening state was not established.", EdgeUnknown
	for _, sock := range s.snap.Sockets {
		if sock.Port == 22 {
			listening, listeningState = "A listener on port 22 was recorded. Reachability from elsewhere was not tested.", EdgeConditional
			break
		}
	}
	b.edge(Edge{From: accepts, To: reach, Verb: "requires", State: listeningState, Reason: listening, Basis: "socket inventory"})
	account := b.node("account", "An eligible account has an empty password")
	b.edge(Edge{From: reach, To: account, Verb: "and requires", State: EdgeUnknown, Reason: "LASA does not read password hashes.", Basis: "not collected"})
	b.g.NoPath = "No account with an empty password is established."
	d.Graph, d.Strategy.Graph = b.g, "prerequisite-chain"
}

func explainRedisAuthentication(s *Service, r domain.ControlResult, d *Detail) {
	if r.Status != domain.ControlFail {
		return
	}
	d.Lead += " A missing directive alone does not show that Redis accepts unauthenticated clients."
	d.Risk.Access = "A network or local connection to the Redis port or socket."
	d.Risk.Conditions = []string{"The running server loaded this file and no runtime CONFIG SET changed it.", "No ACL file or default-user rule requires a password.", "bind, protected-mode, the socket permissions and firewalls allow the client."}
	d.Risk.Consequence = "If all of those hold, a client that can connect could read and change data without authenticating."
	d.Risk.Unknowns = []Gap{{Missing: "ACL users, the runtime configuration and which file the running server loaded.", Effect: "Unauthenticated access is not established.", Resolve: "As the service owner, review ACL LIST and CONFIG GET on the server in a session that does not log the output."}}
	b := newBuilder()
	source := "Redis configuration"
	var evidence []string
	if len(d.Facts) > 0 {
		source, evidence = d.Facts[0].Source, ids(d.Facts[0])
	}
	absent := b.node("absent", "requirepass: no nonempty value")
	b.edge(Edge{From: b.node("source", source), To: absent, Verb: "records", State: EdgeObserved, Reason: "Presence only; the value is never read into the report.", Evidence: evidence, Basis: "observed configuration"})
	noACL := b.node("acl", "No other rule requires authentication")
	b.edge(Edge{From: absent, To: noACL, Verb: "matters only if", State: EdgeUnknown, Reason: "ACL and runtime overrides were not inspected.", Basis: "not collected"})
	reach := b.node("reach", "A client can connect")
	b.edge(Edge{From: noACL, To: reach, Verb: "and only if", State: EdgeUnknown, Reason: "Bind address and network reachability were not established by this rule.", Basis: "not tested"})
	b.edge(Edge{From: reach, To: b.node("data", "Redis data"), Verb: "could then read or change", State: EdgeConditional, Reason: "Conditional on every earlier step.", Basis: "not tested"})
	d.Graph, d.Strategy.Graph = b.g, "prerequisite-chain"
}

func explainLAPSLength(_ *Service, r domain.ControlResult, d *Detail) {
	d.Fix.Owner = "The Windows LAPS policy: Intune or another CSP, or Group Policy under Computer Configuration > Administrative Templates > System > LAPS. This rule reads the Group Policy location."
	if r.Status == domain.ControlNotApplicable {
		return
	}
	d.Risk.Unknowns = append(d.Risk.Unknowns, Gap{
		Missing: "Whether a higher-precedence LAPS source sets a different length. A LAPS CSP policy under HKLM\\Software\\Microsoft\\Policies\\LAPS overrides Group Policy.",
		Effect:  "The value read here may not be the one LAPS applies.",
		Resolve: "Read PasswordLength under that CSP key, and check the LAPS operational event log for the policy source in use.",
	})
	d.Risk.Conditions = append(d.Risk.Conditions, "Applies to the local administrator account that Windows LAPS manages. LASA did not read or rotate any password.")
}

func explainSystemSignatures(_ *Service, r domain.ControlResult, d *Detail) {
	failed := names(d.Resources.Items, domain.ControlFail, 5)
	unchecked := names(d.Resources.Items, domain.ControlUnknown, 5)
	switch {
	case r.Status == domain.ControlFail && failed != "":
		d.Lead = "Signature verification failed for " + failed + "."
		if unchecked != "" {
			d.Lead += " Not checked: " + unchecked + ". Those are neither passing nor failing."
		}
		d.Risk.Consequence = "A failed verification needs investigation. It is not by itself proof that the file was replaced."
	case r.Status == domain.ControlUnknown:
		d.Lead = "Not decided. No checked binary failed, but the signature inventory is incomplete"
		if unchecked != "" {
			d.Lead += ": " + unchecked + " could not be verified"
		}
		d.Lead += ". Zero failures in a partial check is not a pass."
	}
}
