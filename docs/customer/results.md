# Understanding results and changes

[Documentation home](../../README.md)

## Start with scope and coverage

Before reviewing a finding, check the scan scope, profile and coverage. In JSON, see `host.scope`, `profile`, `coverage`, `complete` and `diagnostics`.

Coverage records attempted, successful, skipped, unsupported and inconclusive checks. Skipped or inconclusive work makes a collector partial. An established absence, such as an excluded symlink, missing root or unavailable kernel control, counts as unsupported. One process can contribute to several counters when LASA reads its status but cannot read its descriptors. Read the counters per collector and subcheck.

Permissions, process exits and resource limits can leave checks incomplete. LASA marks a control unsupported only when it can inspect the populated parent interface. For example, if securityfs is unmounted, LSM controls stay unknown.

## Observation states

| State | Interpretation |
| --- | --- |
| `observed` | The value was obtained or a supported deduction was established |
| `not_observed` | A condition was evaluated and not established as present |
| `unknown` | Missing, inaccessible, conflicting, truncated or otherwise inadequate evidence |
| `not_applicable` | This check does not apply to the subject or value type |

Use the saved rule evaluations to distinguish a negative result from a rule that lacked evidence.

## Three independent risk dimensions

**Severity** describes the rule's potential consequence: informational, low, medium, high or critical. **Confidence** describes the evidence and inference: confirmed, high, medium, low or unknown. Builtin findings currently use high or medium confidence; LASA does not label an inferred compromise scenario confirmed. **Exposure** describes reachability evidence:

- `confirmed`: independently verified exposure evidence; static collection does not produce this state.
- `potential`: a non-loopback endpoint, including wildcard bindings, was observed.
- `local`: the endpoint is loopback or UNIX-local; this is not a blanket statement about other relay/proxy paths.
- `unknown`: reachability could not be established for the subject.

IPv6 wildcard bindings do not establish that IPv4 traffic will be accepted. LASA does not infer dual-stack policy, firewall rules, upstream NAT, cloud security groups or public load balancers from a bind address.

## What a finding contains

A finding includes a fingerprint, versioned rule identity, affected subject, severity/confidence/exposure, supporting observation references, prerequisites, a conditional scenario, uncertainties, remediation and a transparent priority score. Related process instances can share a stable finding identity; their evidence is retained rather than treated as separate scan executions.

Use `lasa explain` to inspect the recorded evidence. Findings describe conditions and possible consequences. Review suggested changes against the workload before applying them. LASA leaves remediation to the operator.

## Priority scores

The current score is a bounded 0–100 prioritization index. Each finding exports the scoring version and named contributions. It combines rule consequence, exposure evidence and observed initial-user-namespace privilege. It is not a probability, compliance score or estimate of successful exploitation.

LSM presence and enabled seccomp do not automatically earn risk reductions: configuration presence alone does not prove an effective mitigation. Compare priorities within the documented scoring version; changing a rule or score version can change a finding's meaning.

## Conditional scenarios and attack paths

The report connects observed relationships such as process ownership of a listener and possession of a capability. Any step requiring compromise, write access not fully proven, a later service restart or a particular upstream policy remains conditional. LASA does not invent a missing vulnerability to turn adjacent facts into an exploit chain.

Current correlations are local evidence combinations centered on a subject. They are not an enterprise-wide lateral movement simulation or a proof that every listed graph neighbor forms one executable sequence.

## Comparing snapshots

`lasa diff old.report.json new.report.json` requires matching host identities. It classifies findings as new, continuing, materially changed, resolved or unknown. Material changes include priority, severity, confidence, exposure and suppression status.

A missing rule finding is marked resolved when the newer report uses the same profile, contains an explicit negative or not-applicable evaluation of the same rule for the same stable subject, and every collector that supplied that evaluation's evidence completed its scope. A missing catalog finding is marked resolved when the current control result is `PASS` or `NOT_APPLICABLE` and every collector that supplied that control's evidence completed its scope. Derived facts are traced back to the collectors that produced their inputs. Gaps in unrelated collectors do not block a verified resolution. Disappearing or unenumerated assets remain unknown, and `unknown_reasons` states why for each unknown finding. This conservative policy can require a follow-up scan before a dashboard can claim resolution. Broader file roots or a different profile also affect comparability; record scan scope alongside reports.

Fingerprint stability favors service identity, executable and stable cgroup context rather than PID alone. A resource rename, host identity change, container replacement or rule version change can legitimately yield a new fingerprint. A missing machine ID forces a boot-scoped fallback and is diagnosed; it weakens continuity across reboots.

## Suppressions

Suppression acknowledges a reviewed finding without removing its evidence. Create a local JSON file:

```json
{
  "schema": "lasa.suppressions/v1",
  "entries": [
    {
      "fingerprint": "REPLACE_WITH_FULL_FINDING_FINGERPRINT",
      "justification": "Temporary exception approved under change SEC-123; compensating controls verified by owner.",
      "expires": "2026-12-01T00:00:00Z"
    }
  ]
}
```

Apply with `--suppressions exceptions.json`. A unique fingerprint and nonempty justification are mandatory; expiration is optional. Expired entries no longer suppress. Suppressed data stays in reports and SARIF exports, but does not trigger `--fail-on`. Protect and review this file as security policy; the daemon loads it at startup, so restart after a change.

## Report formats

- **Terminal** shows counts, collection gaps and the highest-priority findings. Add `--verbose` for evidence and commands, `--min-severity high` to filter the display, or `--limit 0` to show all findings.
- **JSON** preserves every observation, finding and diagnostic in a versioned schema. Empty collections use `[]` or `{}`.
- **HTML** opens offline in a browser. Expand a finding for recorded evidence or use the section links to review coverage and diagnostics.
- **SARIF 2.1.0** uses logical locations for affected resources and `file://` artifact locations for files. GitHub views that require repository locations may omit host findings. Keep JSON or HTML as the operational record.
