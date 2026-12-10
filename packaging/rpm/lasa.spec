%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}
%global _clamp_mtime_to_source_date_epoch 1
%global _use_source_date_epoch_as_buildtime 1

Name:           lasa
Version:        %{_lasa_version}
Release:        1
Summary:        Scoped read-only Linux attack surface analyzer
License:        MIT
URL:            https://github.com/jasonachkar/lasa
Packager:       Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com>
AutoReqProv:    no

%description
LASA collects bounded, read-only local Linux metadata and reports
evidence-backed conditional risks. It requires Linux openat2 support
(normally kernel 5.6+ or a backported enterprise kernel) and visible
procfs. Installing this package never enables a service or starts a scan.

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}%{_bindir}
install -d -m 0755 %{buildroot}%{_mandir}/man1
install -d -m 0755 %{buildroot}%{_datadir}/bash-completion/completions
install -d -m 0755 %{buildroot}%{_datadir}/zsh/site-functions
install -d -m 0755 %{buildroot}%{_datadir}/fish/vendor_completions.d
install -d -m 0755 %{buildroot}%{_datadir}/doc/lasa/examples
install -d -m 0755 %{buildroot}%{_datadir}/licenses/lasa

install -m 0755 %{_lasa_stage}/usr/bin/lasa %{buildroot}%{_bindir}/lasa
install -m 0644 %{_lasa_stage}/usr/share/man/man1/lasa.1.gz %{buildroot}%{_mandir}/man1/lasa.1.gz
install -m 0644 %{_lasa_stage}/usr/share/bash-completion/completions/lasa %{buildroot}%{_datadir}/bash-completion/completions/lasa
install -m 0644 %{_lasa_stage}/usr/share/zsh/site-functions/_lasa %{buildroot}%{_datadir}/zsh/site-functions/_lasa
install -m 0644 %{_lasa_stage}/usr/share/fish/vendor_completions.d/lasa.fish %{buildroot}%{_datadir}/fish/vendor_completions.d/lasa.fish
cp -a %{_lasa_stage}/usr/share/doc/lasa/. %{buildroot}%{_datadir}/doc/lasa/
cp -a %{_lasa_stage}/usr/share/licenses/lasa/. %{buildroot}%{_datadir}/licenses/lasa/

%files
%defattr(-,root,root,-)
%attr(0755,root,root) %{_bindir}/lasa
%{_mandir}/man1/lasa.1.gz
%{_datadir}/bash-completion/completions/lasa
%{_datadir}/zsh/site-functions/_lasa
%{_datadir}/fish/vendor_completions.d/lasa.fish
%dir %{_datadir}/doc/lasa
%dir %{_datadir}/doc/lasa/examples
%{_datadir}/doc/lasa/*.md
%{_datadir}/doc/lasa/examples/*
%dir %{_datadir}/licenses/lasa
%license %{_datadir}/licenses/lasa/*

%changelog
* Thu Dec 10 2026 Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com> - %{_lasa_version}-1
- Automated release package for LASA %{_lasa_version}
