# Official Alpine Linux (`aports`) Submission Guide

- **Package name availability**: `lasa` is available in Alpine `aports` (`testing`/`community`).
- **Owner actions required**:
  1. Fork `https://gitlab.alpinelinux.org/alpine/aports`.
  2. Place `APKBUILD` in `testing/lasa/APKBUILD` (new packages enter `testing/` before moving to `community/`).
  3. Generate checksums with `abuild checksum`, build and test cleanly in Alpine `edge` (`abuild -r`), and open a GitLab Merge Request.
  4. Verify Go version availability in Alpine `edge` (requires Go 1.27+ or Alpine's current Go toolchain).
