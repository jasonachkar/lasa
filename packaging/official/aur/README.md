# Arch AUR (`lasa-bin`) and Official Repository Guide

- **Package name availability**: Neither `lasa` nor `lasa-bin` is registered in the AUR or Arch `[extra]`.
- **Important distinction**: The AUR is a community-maintained user repository, NOT an official Arch Linux repository. LASA's signed pacman repository at `https://lasa.secureobs.com/arch/$arch` remains the primary supported installation path for Arch Linux.
- **Owner actions required for AUR publication**:
  1. Register an AUR account at `https://aur.archlinux.org/` and upload your SSH key.
  2. Clone `ssh://aur@aur.archlinux.org/lasa-bin.git`.
  3. Substitute `pkgver` and the exact SHA-256 digests from the published GitHub Release `SHA256SUMS`.
  4. Generate `.SRCINFO` with `makepkg --printsrcinfo > .SRCINFO`, test with `makepkg -si` and `namcap`, and push.
- **Official Arch `[extra]` inclusion**: Requires sponsorship and adoption by an Arch Linux Package Maintainer (usually following sustained community demand on AUR).
