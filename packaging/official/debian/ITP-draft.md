To: submit@bugs.debian.org
Subject: ITP: lasa -- scoped read-only Linux attack surface analyzer

Package: wnpp
Severity: wishlist
Owner: Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com>
X-Debbugs-Cc: debian-devel@lists.debian.org, debian-go@lists.debian.org

* Package name    : lasa
  Version         : 0.2.2
  Upstream Author : Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com>
* URL             : https://lasa.secureobs.com
* License         : MIT
  Programming Lang: Go, C (optional eBPF CO-RE sensor)
  Description     : scoped read-only Linux attack surface analyzer

LASA inspects bounded, read-only local Linux metadata (processes,
credentials, network listeners, scoped security-sensitive file
permissions, and selected kernel controls) and reports evidence-backed
conditional risks in terminal, JSON, HTML, and SARIF formats.

LASA runs offline by default, requires Linux openat2 support and visible
procfs, never enables services during package installation, and has a
minimal dependency footprint.

I intend to maintain this package within the Debian Go Packaging Team
and will seek a sponsor through RFS once the packaging passes sid
sbuild, lintian, and autopkgtest checks.
