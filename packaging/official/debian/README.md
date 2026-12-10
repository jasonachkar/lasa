# Official Debian and Ubuntu Inclusion Guide

## Status

- **Package name availability**: `lasa` does not conflict with any existing Debian or Ubuntu package (distinct from `lhasa`, an LZH archiver).
- **Current distribution channel**: LASA is already distributed through its signed APT repository at `https://lasa.secureobs.com/apt`.
- **Official archive status**: Source packaging and submission drafts are prepared here; official Debian and Ubuntu archive inclusion requires external Debian Developer sponsorship, NEW queue review, and Ubuntu sync schedules.

## Technical Requirements and Gaps to Address Before Upload

1. **DFSG eBPF source rebuild**:
   - Official Debian policy forbids shipping pre-compiled binary objects without rebuilding them from source during `debian/rules`.
   - `debian/rules` explicitly removes `internal/collector/ebpf/sensor_bpfel.o` and `sensor_bpfel.go` and regenerates them from `bpf/lasa.bpf.c` using Debian's `clang`, `llvm`, and `libbpf-dev`.
   - Do not ship prebuilt `.o` files in the `.orig.tar.xz` without matching `Files-Excluded` in `debian/copyright` if DFSG repacking is requested by ftpmasters.

2. **Go toolchain and unvendored dependencies**:
   - LASA targets Go `1.27.4` with 6 direct/indirect modules (`github.com/cilium/ebpf`, `github.com/clipperhouse/displaywidth`, `github.com/clipperhouse/uax29/v2`, `github.com/spf13/cobra`, `github.com/spf13/pflag`, `golang.org/x/sys`, `gopkg.in/yaml.v3`).
   - Debian Go policy requires packaging missing Go library modules (`golang-github-clipperhouse-displaywidth-dev`, `golang-github-clipperhouse-uax29-dev`) or ensuring Debian `unstable` has the required `golang-any` and `golang-github-cilium-ebpf-dev` versions.
   - Never weaken LASA's security guarantees or `openat2` enforcement to accommodate older Debian releases.

3. **Ubuntu availability**:
   - Once accepted into Debian `unstable`/`testing`, Ubuntu automatically syncs eligible packages into Ubuntu `universe` prior to Debian Import Freeze for the next Ubuntu release.
   - Until accepted, do not advertise `sudo apt install lasa` as working on a fresh Debian/Ubuntu machine without first registering `https://lasa.secureobs.com/apt`.

## Maintainer Workflow (Requires Owner Action)

1. File the ITP bug using `ITP-draft.md` (`reportbug wnpp`).
2. Package any missing Go library dependencies in Debian Salsa (`go-team/packages/`).
3. Build and test in Debian `sid`:
   ```bash
   gbp buildpackage --git-builder=sbuild
   lintian --info --display-info --pedantic ../lasa_*_amd64.changes
   autopkgtest ../lasa_*_amd64.changes -- null
   ```
4. Upload to `mentors.debian.net` and submit `RFS-draft.md`.
