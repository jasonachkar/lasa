# openSUSE Build Service (OBS) and Factory Submission Guide

- **Package name availability**: `lasa` is available on OBS / openSUSE Factory.
- **Owner actions required**:
  1. Create an openSUSE Build Service account at `https://build.opensuse.org/`.
  2. Create `home:<user>:lasa` (or request inclusion in `security` devel project).
  3. Upload `packaging/official/fedora/lasa.spec` (adapted for `go_modules` vendor tarball) and `_service`, run `osc service manualrun`, verify clean builds for `openSUSE_Tumbleweed` and `16.0` on `x86_64` and `aarch64`, and submit (`osc sr`) to `security` -> `openSUSE:Factory`.
