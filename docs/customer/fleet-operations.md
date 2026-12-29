# Authorized Fleet Operations

[Documentation home](../../README.md) · [Network security](network-security.md) · [Device integrations](device-integrations.md)

LASA's fleet subsystem (`lasa fleet`) manages explicitly enrolled devices and authorized read-only integrations with strict local state privacy (`0700` directory, `0600` file permissions).

## Guarantees

- **Zero auto-enrollment**: Discovered network neighbors remain classified as `unverified` until explicitly enrolled by an administrator with a documented scope.
- **No plaintext token storage**: Enrollment tokens are supplied via environment variable (`--token-env`, never argv) and stored strictly as non-reversible `sha256:` fingerprints.
- **Signed host identity**: Host enrollment requires `--identity-key`. Submitted host reports must carry a snapshot evidence manifest signed by that key, and the report host ID must match the enrolled asset. A credential fingerprint alone does not authenticate a report.
- **Immediate revocation**: `lasa fleet revoke --asset <id>` immediately blocks subsequent assessment ingestion and logs a drift event.
- **Credential rotation**: `lasa fleet rotate --asset <id>` replaces the stored fingerprint from a new environment token.
- **Credential expiration & drift tracking**: Expired enrollments reject updates honestly; verdict transitions (`PASS` → `FAIL`, etc.) are logged in bounded drift history.
- **No fabricated freshness**: `lasa fleet run` does not reread an old report to refresh assessment time. Unavailable devices keep their previous verdict until a newly authenticated report or authorized collection arrives.
- **Read-only integration guard**: `internal/netsec.SafeAPIClient` enforces explicit origin allowlisting, HTTPS-only transport, TLS verification, connection-time destination checks, SSRF blocking (loopback, link-local, cloud metadata `169.254.169.254` / `fd00:ec2::254`, and private IPs outside an authorized CIDR), cross-origin redirect rejection, timeouts, rate limits, and 4 MiB response caps. Private destinations always require that CIDR; a compatibility flag cannot grant unrestricted private-network access.

## Which host reports can I submit?

Enroll the host with its public key and its exact `host.id` before scanning. Use `lasa scan --format json --signing-key-dir <directory> --output host.report.json` on that host. Keep the private signing key on the host.

Fleet intake requires a fresh, signed full scan. The v4 digest covers the complete normalized report, including the verdict, platform, counts and findings. The coordinator checks the host, operating system, collection window, scan ID, signature, control totals and mandatory outcomes. It records the collection time even if the upload arrives later. A rejected submission leaves the last accepted result in place.

You can still use `lasa evidence verify` to verify a v2 signature over remediation evidence or a v3 endorsement of a targeted refresh. For fleet intake, run a new signed full scan. The signature identifies the signing key. It cannot establish that a compromised host reported its own state accurately.

## Commands

<!-- lasa:platform linux -->
```bash
lasa fleet init --scope org:prod
lasa fleet status
LASA_ENROLL_TOKEN="..." lasa fleet enroll --asset host:srv-01 --class linux_server --scope org:prod --ttl-hours 720 --identity-key host.pub.json
LASA_ENROLL_TOKEN="..." lasa fleet assess --asset host:srv-01 --report host.report.json --nonce unique-nonce
lasa fleet enroll --asset fw-1 --class firewall --scope org:prod --provider opnsense-api --origin https://fw.example --cidr 10.0.0.0/24 --username-env OPN_USER --credential-env OPN_KEY
lasa fleet rotate --asset host:srv-01
lasa fleet schedule
lasa fleet run
lasa fleet run --loop --interval 15m
lasa fleet history
lasa fleet drift
lasa fleet doctor
lasa fleet list
lasa fleet sync
lasa fleet sync --enable --output fleet.secureobs.json
lasa fleet revoke --asset host:srv-01
```

Synchronization stays off until `lasa fleet sync --enable`. LASA uploads through the SecureObs CLI (`secureobs`), which holds the sign-in: run `secureobs auth login`, or set `SECUREOBS_API_KEY` for a service.

```bash
lasa fleet sync --upload --register-asset --project-id <project-id>   # first upload
lasa fleet sync --upload --auto                                       # then after every `lasa fleet run` cycle
```

An unreachable server is retried up to three times. A failed automatic upload does not stop assessment: `lasa fleet sync` shows the error and the next cycle tries again. `--output` saves the redacted `lasa.network.report/v1` report without sending it. To upload a saved report yourself:

<!-- lasa:platform linux macos windows -->
```sh
secureobs findings upload fleet.secureobs.json
```

The first upload must also register the asset with your project; the SecureObs CLI error message names the option to add. The export carries the asset inventory, segmentation findings and cross-asset control results. SecureObs CLI 0.3.0 or later raises a finding for a failed cross-asset control that no segmentation finding already covers; older releases ignore those results. An upload never resolves an earlier finding.

Scheduled assessment uses local authenticated reports for hosts and authorized read-only providers for enrolled network devices. A device that becomes unavailable keeps its previous verdict. Findings resolve only after a fresh authenticated reassessment. Provider collection remains unverified until an independent receipt is checked, so a successful API response does not become a verified PASS.

Packaged coordinator units:

- Linux: `deploy/systemd/lasa-fleet.service`
- macOS: `deploy/launchd/com.lasa.fleet.plist`
- Windows: `deploy/windows/lasa-fleet-task.xml`
