Name:           lasa
Version:        0.2.2
Release:        1%{?dist}
Summary:        Scoped read-only Linux attack surface analyzer
License:        MIT
URL:            https://lasa.secureobs.com
Source0:        https://github.com/jasonachkar/lasa/archive/refs/tags/v%{version}.tar.gz

ExclusiveArch:  x86_64 aarch64
BuildRequires:  golang >= 1.27
BuildRequires:  clang
BuildRequires:  llvm
BuildRequires:  libbpf-devel
BuildRequires:  kernel-headers

%description
LASA collects bounded, read-only local Linux metadata across processes,
sockets, scoped filesystem paths, and kernel controls, then evaluates
deterministic local rules to report evidence-backed conditional risks.

%prep
%autosetup -n lasa-%{version}

%build
export CGO_ENABLED=0
export GOTOOLCHAIN=local
go build -trimpath -buildvcs=false \
  -ldflags="-s -w -buildid= -X github.com/jasonachkar/lasa/internal/domain.Version=%{version}" \
  -o bin/lasa ./cmd/lasa

%install
install -Dm0755 bin/lasa %{buildroot}%{_bindir}/lasa
install -dm0755 %{buildroot}%{_mandir}/man1 \
  %{buildroot}%{_datadir}/bash-completion/completions \
  %{buildroot}%{_datadir}/zsh/site-functions \
  %{buildroot}%{_datadir}/fish/vendor_completions.d \
  %{buildroot}%{_docdir}/lasa/examples
bin/lasa __man > %{buildroot}%{_mandir}/man1/lasa.1
bin/lasa completion bash > %{buildroot}%{_datadir}/bash-completion/completions/lasa
bin/lasa completion zsh > %{buildroot}%{_datadir}/zsh/site-functions/_lasa
bin/lasa completion fish > %{buildroot}%{_datadir}/fish/vendor_completions.d/lasa.fish
install -m0644 docs/customer/*.md %{buildroot}%{_docdir}/lasa/
sed 's@/usr/local/bin/lasa@/usr/bin/lasa@g' deploy/systemd/lasa.service > %{buildroot}%{_docdir}/lasa/examples/lasa.service
sed 's@/usr/local/bin/lasa@/usr/bin/lasa@g' deploy/systemd/lasa-deep.service > %{buildroot}%{_docdir}/lasa/examples/lasa-deep.service

%check
go test ./...

%files
%license LICENSE THIRD_PARTY_NOTICES.md
%doc README.md CHANGELOG.md %{_docdir}/lasa/*.md %{_docdir}/lasa/examples/*
%{_bindir}/lasa
%{_mandir}/man1/lasa.1*
%{_datadir}/bash-completion/completions/lasa
%{_datadir}/zsh/site-functions/_lasa
%{_datadir}/fish/vendor_completions.d/lasa.fish

%changelog
* Thu Dec 10 2026 Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com> - 0.2.2-1
- Initial Fedora Package Collection submission spec
