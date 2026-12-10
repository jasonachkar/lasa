# Third-party notices

LASA's original source is under the repository [MIT license](LICENSE). Binary distributions include Go standard-library and third-party module code. Preserve the applicable notices and review exact license files when assembling a release.

| Component | License family / notice source |
| --- | --- |
| Go standard library | BSD-style license in the supported Go distribution |
| github.com/cilium/ebpf | MIT; see module LICENSE |
| github.com/clipperhouse/displaywidth and github.com/clipperhouse/uax29/v2 | MIT; see each module LICENSE |
| github.com/spf13/cobra | Apache-2.0; see module LICENSE.txt |
| github.com/spf13/pflag | BSD-3-Clause; see module LICENSE |
| golang.org/x/sys | BSD-3-Clause; see module LICENSE and PATENTS where applicable |
| gopkg.in/yaml.v3 | MIT and Apache-2.0 notices; see module LICENSE and NOTICE |
| libbpf BPF helper headers used for compilation | See libbpf header SPDX identifiers and license notices; build dependency, not a userspace shared library link |

The embedded BPF program declares `Dual MIT/GPL` to the kernel and its LASA source is MIT. Module checksums and SBOMs inventory exact versions; this table does not assert that transitive license review or a legal compliance audit has been completed. Release tooling should bundle the exact applicable license/notice texts, not only this summary.

## Documentation website

The customer website uses Astro, Starlight, Expressive Code and Pagefind, pinned in `docs-site/package-lock.json`. The build publishes their applicable licenses with the documentation at `assets/licenses/NOTICE.txt`. It also includes the notices in `docs-site/legacy-notices.txt` for earlier documentation assets.
