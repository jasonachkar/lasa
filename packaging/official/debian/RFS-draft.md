To: submit@bugs.debian.org
Subject: RFS: lasa/0.2.2-1 [ITP] -- scoped read-only Linux attack surface analyzer

Package: sponsorship-requests
Severity: wishlist
X-Debbugs-Cc: debian-go@lists.debian.org

Dear mentors and Debian Go Packaging Team,

I am looking for a sponsor for my package "lasa":

 * Package name     : lasa
   Version          : 0.2.2-1
   Upstream contact : Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com>
 * URL              : https://lasa.secureobs.com
 * License          : MIT
 * Vcs              : https://salsa.debian.org/go-team/packages/lasa
   Section          : utils

It builds this binary package:

  lasa - scoped read-only Linux attack surface analyzer

Changes since the initial upload:

  lasa (0.2.2-1) unstable; urgency=medium

    * Initial release (Closes: #<ITP-BUG-NUMBER>).

Verification completed before upload:
- Clean sid build via sbuild/pbuilder with eBPF CO-RE object rebuilt from
  bpf/lasa.bpf.c using Debian's clang and libbpf-dev.
- Clean lintian run (lintian --pedantic --info).
- Passing DEP-8 autopkgtest (debian/tests/smoke).
- Reproducible build verification (reprotest).

Regards,
Jason Achkar Diab
