# Draft GitHub Security Advisory — Redis `requirepass` disclosure

Status: **draft only**. Do not publish this advisory, tag a release, or notify users until a maintainer reviews the affected range, the fixed release, and the coordinated disclosure text.

## Summary

LASA `v0.11.0` could copy a Redis `requirepass` value from `/etc/redis/redis.conf` into observation values and then into exported reports. Anyone who scanned a Linux host with Redis authentication configured and shared the resulting JSON, HTML, SARIF, terminal, TUI or SecureObs output may have disclosed that credential.

## Affected versions

- Affected: **`v0.11.0`** (`d6a6fe9`, PR #74). This is the first published release that included `LASA-LNX-CFG-0498` using `LinuxConfigKV` / `EvalNotEq ""`.
- Not affected: `v0.10.0` and earlier published tags, which did not collect this Redis observation.
- Fixed: the first release that includes the presence-only collector, centralized sanitization, and historical re-export protection from this branch. The fixed version is assigned by the normal automated release after merge; do not invent or pre-tag it here.

## Impact

- Confidentiality of Redis authentication material in saved or shared LASA reports.
- No change to Redis itself. LASA remains a local, read-only scanner and did not transmit the credential over the network as part of collection.

## Fix

- `LASA-LNX-CFG-0498` records only `configured`, `absent`, or `UNKNOWN`.
- Empty, commented, missing, quoted-empty, and later-overridden `requirepass` settings are treated as absent.
- Observations are sanitized before scan results are returned, persisted, rendered, or re-exported.
- Legacy `v0.11.0` reports are sanitized when opened with `lasa report` and other export paths.

## Recommended actions

1. Upgrade to the first release that contains this fix.
2. Treat any `v0.11.0` report from a Redis host as potentially sensitive.
3. Rotate Redis `requirepass` values if those reports were stored outside a trusted boundary or shared.
4. Re-export retained reports with the patched LASA before further sharing.
5. Do not paste unredacted reports into tickets, chat, or public issues.

## Maintainer checklist

- [ ] Confirm the merged commit and first fixed release version.
- [ ] Request a CVE if required by the project's disclosure policy.
- [ ] Publish the GitHub Security Advisory.
- [ ] Include the Security section in the automated release notes.
- [ ] Do not attach customer reports or real credentials to the advisory.

## Draft advisory text

**Title:** LASA v0.11.0 may include Redis requirepass values in exported reports

**Description:**
LASA v0.11.0 recorded the Redis `requirepass` directive as the observation value for `LASA-LNX-CFG-0498`. Exported JSON, HTML, SARIF, terminal, interactive and SecureObs reports could therefore contain the Redis authentication secret. Later versions collect presence only and sanitize historical reports on re-export. Users who generated and shared v0.11.0 reports from Redis hosts should upgrade, rotate the Redis credential if those reports left a trusted boundary, and re-export retained reports with the patched release.

## Draft release note

Security: LASA now records Redis authentication as configured or absent and sanitizes saved reports before persistence and re-export. If you scanned a Redis host with v0.11.0 and shared the report, rotate the Redis `requirepass` value and upgrade.
