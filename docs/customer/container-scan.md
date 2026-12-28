# Container scan

[Documentation home](../../README.md) · [Standard scan](standard-scan.md) · [Operations](operations.md)

The `container` profile records explicitly in the report metadata that LASA ran inside a container's namespace view rather than on a full host.

## Run a container scan

<!-- lasa:platform linux -->
```sh
lasa scan --profile container
lasa scan --profile container --roots /etc/sudoers.d,/app/bin --strict
```

Using the minimal scratch container image:

<!-- lasa:platform linux -->
```sh
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges lasa:local
```

## What container mode changes

- Sets `host.scope` to explicitly declare a container-only view so downstream consumers and reviewers never mistake a container snapshot for a full host audit.
- Keeps the lightweight `standard` resource budgets (`30s` timeout, `4096` processes/files, `512` FDs).
- Does **not** grant or request host access, `--privileged`, or mounted Docker sockets.

## Expected container limitations

- Only processes, sockets, and mounts visible in the container's namespaces are inspected.
- Missing `/sys/kernel/security` leaves LSM and lockdown checks `unknown`.
- When PAM configuration is readable and `pam_pwquality` or `pam_faillock` is not enabled, the related quality and lockout setting controls are `NOT_APPLICABLE`. Missing PAM evidence stays `UNKNOWN`.
- Container cgroup strings are recorded as hints (`container_hint`), not as proof of container isolation strength.
- Run `lasa doctor` inside the container to verify `openat2` and `procfs` visibility before automating scans.
