# Authorized Fleet Operations

LASA's fleet subsystem (`lasa fleet`) manages explicitly enrolled devices and authorized read-only integrations with strict local state privacy (`0700` directory, `0600` file permissions).

## Guarantees

- **Zero auto-enrollment**: Discovered network neighbors remain classified as `unverified` until explicitly enrolled by an administrator with a documented scope.
- **No plaintext token storage**: Enrollment tokens are supplied via environment variable (`--token-env`, never argv) and stored strictly as non-reversible `sha256:` fingerprints.
- **Immediate revocation**: `lasa fleet revoke --asset <id>` immediately blocks subsequent assessment ingestion and logs a drift event.
- **Credential expiration & drift tracking**: Expired enrollments reject updates honestly; verdict transitions (`PASS` → `FAIL`, etc.) are logged in bounded drift history.
- **Read-only integration guard**: `internal/netsec.SafeAPIClient` enforces explicit origin allowlisting, HTTPS-only transport, TLS verification, connection-time destination checks, SSRF blocking (loopback, link-local, cloud metadata `169.254.169.254` / `fd00:ec2::254`, and private IPs outside an authorized CIDR), cross-origin redirect rejection, timeouts, rate limits, and 4 MiB response caps.

## Commands

```bash
lasa fleet status
LASA_ENROLL_TOKEN="..." lasa fleet enroll --asset host:srv-01 --class linux_server --scope org:prod --ttl-hours 720
lasa fleet revoke --asset host:srv-01
```
