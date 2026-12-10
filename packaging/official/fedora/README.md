# Official Fedora and EPEL Submission Guide

- **Package name availability**: `lasa` is available in Fedora and EPEL (no conflict).
- **Eligibility**:
  - **Fedora (Rawhide / current stable)**: Eligible once dependencies are either vendored via Fedora Go Vendor Guidelines (`go_vendor_archive`) or packaged as `golang-*` RPMs.
  - **EPEL 9 / EPEL 10**: Eligible once accepted in Fedora (EL 9/10 kernels support `openat2`). **EPEL 8 is ineligible** because EL 8 kernel 4.18 lacks `openat2`.
- **Owner actions required**:
  1. Create a Fedora Account System (FAS) account and sign the FPCA.
  2. Prepare a vendored source archive (`go mod vendor`) or package missing Go libs in Fedora.
  3. Run `fedora-review` and `rpmlint` against a Koji scratch build (`koji build --scratch rawhide lasa-*.src.rpm`).
  4. File a Fedora Bugzilla Package Review request and seek a Fedora Packager sponsor.
