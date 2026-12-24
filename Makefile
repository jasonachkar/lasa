SHELL := /bin/sh
GO ?= go
GO_VERSION := 1.27.5
VERSION ?= 0.1.0-dev
VULN_DB ?=
FUZZTIME ?= 3s
COVERAGE_MIN ?= 85
COVERAGE_CORE_MIN ?= 95
COVERAGE_CORE_REGEX := ^github\.com/jasonachkar/lasa/internal/(assessment|authz|correlation|evidence|graph|policy|report|rules|scoring|vuln)/
BIN := bin/lasa
LDFLAGS := -s -w -buildid= -X github.com/jasonachkar/lasa/internal/domain.Version=$(VERSION)
export GOTOOLCHAIN := local

.PHONY: all build test test-updater coverage vet fmt lint vuln deps race check release-binaries reproducible tools sbom-tool security-tools bpf fuzz fuzz-shard-1 fuzz-shard-2 fuzz-shard-3 notices sbom packages verify-packages test-packages distribution-dry-run print-version clean cross-platform-binaries cross-platform-packages
all: build
build:
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags='$(LDFLAGS)' -o $(BIN) ./cmd/lasa
test:
	$(GO) test ./...
test-updater:
	$(GO) test -race ./internal/update/... ./internal/cli/... -run 'Test.*Update|TestParse|TestDetect|TestLoadEmbedded|TestOpenPGP|TestManifest|TestHTTPFetcher|TestExtract|TestStandalone|TestAPT|TestRPM|TestPacman|TestAPK|TestHomebrew'
coverage:
	@mkdir -p .build
	$(GO) test -coverpkg=./... -covermode=atomic -coverprofile=.build/coverage.out ./...
	@$(GO) tool cover -func=.build/coverage.out > .build/coverage.txt
	@awk -v min=$(COVERAGE_MIN) '/^total:/ { seen=1; print "Overall Go coverage " $$NF " (minimum " min "%)"; if ($$NF+0 < min) exit 1 } END { if (!seen) exit 1 }' .build/coverage.txt
	@awk -v min=$(COVERAGE_CORE_MIN) -v re='$(COVERAGE_CORE_REGEX)' 'NR>1 && $$1 ~ re { stmts[$$1]=$$2+0; cnt[$$1]+=$$3+0 } END { tot=0; cov=0; for (k in stmts) { tot+=stmts[k]; if (cnt[k]>0) cov+=stmts[k] } if (tot==0) exit 1; pct=(100.0*cov)/tot; printf "Core security-engine coverage %.1f%% (%d/%d statements, minimum %s%%)\n", pct, cov, tot, min; if (pct < min) exit 1 }' .build/coverage.out
race:
	CGO_ENABLED=1 $(GO) test -race ./...
vet:
	$(GO) vet ./...
fmt:
	@test -z "$$(gofmt -l $$(find cmd internal rules test -name '*.go'))" || { gofmt -l $$(find cmd internal rules test -name '*.go'); exit 1; }
lint:
	staticcheck ./...
vuln:
	govulncheck $(if $(VULN_DB),-db $(VULN_DB),) ./...
deps:
	sh scripts/check-dependencies.sh
check: build fmt vet test race lint deps vuln
reproducible:
	VERSION=$(VERSION) sh scripts/reproducible-build.sh
release-binaries:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -ldflags='$(LDFLAGS)' -o dist/lasa-$(VERSION)-linux-amd64 ./cmd/lasa
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -buildvcs=false -ldflags='$(LDFLAGS)' -o dist/lasa-$(VERSION)-linux-arm64 ./cmd/lasa
	cd dist && sha256sum lasa-$(VERSION)-linux-amd64 lasa-$(VERSION)-linux-arm64 > SHA256SUMS
tools: sbom-tool
	$(GO) install honnef.co/go/tools/cmd/staticcheck@v0.8.2
	$(GO) install golang.org/x/vuln/cmd/govulncheck@v1.9.0
	$(GO) install golang.org/x/tools/cmd/goimports@v0.52.0
sbom-tool:
	$(GO) install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.9.0
security-tools:
	$(GO) install github.com/zricethezav/gitleaks/v8@v8.30.1
	$(GO) install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
bpf:
	$(GO) generate ./internal/collector/ebpf
fuzz: fuzz-shard-1 fuzz-shard-2 fuzz-shard-3
# Keep these balanced for independent native CI jobs; make fuzz still runs all.
fuzz-shard-1:
	$(GO) test ./internal/collector/process -run '^$$' -fuzz '^FuzzStat$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/process -run '^$$' -fuzz '^FuzzStatus$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/network -run '^$$' -fuzz '^FuzzSocket$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/network -run '^$$' -fuzz '^FuzzSocketTable$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/identity -run '^$$' -fuzz '^FuzzMountInfo$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/rules -run '^$$' -fuzz '^FuzzLoad$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/report -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/update -run '^$$' -fuzz '^FuzzParseVersion$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/update -run '^$$' -fuzz '^FuzzParseManifest$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/update -run '^$$' -fuzz '^FuzzOpenPGPVerify$$' -fuzztime=$(FUZZTIME) -parallel=2
fuzz-shard-2:
	$(GO) test ./internal/update -run '^$$' -fuzz '^FuzzParseStandaloneReceipt$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/vuln -run '^$$' -fuzz '^FuzzParseOSVRecord$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/vuln -run '^$$' -fuzz '^FuzzCompareSemVer$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/vuln -run '^$$' -fuzz '^FuzzParseMSRCAdvisories$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/vuln -run '^$$' -fuzz '^FuzzParseAppleAdvisories$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/elfsec -run '^$$' -fuzz '^FuzzAnalyzeELF$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/authz -run '^$$' -fuzz '^FuzzParsePOSIXACLXattr$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/authz/winacl -run '^$$' -fuzz '^FuzzParseSDDL$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/authz/winacl -run '^$$' -fuzz '^FuzzParseBinarySD$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/platform/windows -run '^$$' -fuzz '^FuzzCleanWinPath$$' -fuzztime=$(FUZZTIME) -parallel=2
fuzz-shard-3:
	$(GO) test ./internal/platform/windows -run '^$$' -fuzz '^FuzzExtractServiceBinaryPath$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/windows -run '^$$' -fuzz '^FuzzExpandWindowsEnv$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/windows -run '^$$' -fuzz '^FuzzParseTaskActionXML$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/authz/darwin -run '^$$' -fuzz '^FuzzParseDarwinACL$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/platform/darwin -run '^$$' -fuzz '^FuzzParsePlist$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/platform/darwin -run '^$$' -fuzz '^FuzzInspectMachO$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/platform/darwin -run '^$$' -fuzz '^FuzzParseCodeSignatureSuperBlob$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/darwin -run '^$$' -fuzz '^FuzzLaunchdPlistSemantics$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/collector/darwin -run '^$$' -fuzz '^FuzzDarwinTextAndReceiptParsers$$' -fuzztime=$(FUZZTIME) -parallel=2
	$(GO) test ./internal/monitor/fim -run '^$$' -fuzz '^FuzzFIMCheckpointDecode$$' -fuzztime=$(FUZZTIME) -parallel=2
notices:
	sh scripts/package-notices.sh
sbom: release-binaries notices
	GOOS=linux GOARCH=amd64 cyclonedx-gomod bin -json -std -noserial -version v$(VERSION) -output dist/lasa-amd64.cdx.json dist/lasa-$(VERSION)-linux-amd64
	GOOS=linux GOARCH=arm64 cyclonedx-gomod bin -json -std -noserial -version v$(VERSION) -output dist/lasa-arm64.cdx.json dist/lasa-$(VERSION)-linux-arm64
	python3 scripts/security/verify-release-assets.py --canonicalize-sboms dist "$(VERSION)"
packages: sbom
	bash scripts/package-release.sh $(VERSION)
	cd dist && sha256sum -- lasa-$(VERSION)-linux-amd64 lasa-$(VERSION)-linux-arm64 lasa_$(VERSION)_*.deb lasa-$(VERSION)-linux-*.tar.gz lasa-*.cdx.json $$(ls lasa-$(VERSION)-1.*.rpm lasa-$(VERSION)-1-*.pkg.tar.zst lasa-$(VERSION)-r0-*.apk 2>/dev/null || true) > SHA256SUMS
verify-packages:
	bash scripts/verify-packages.sh $(VERSION)
test-packages: packages verify-packages
	bash test/distribution.sh
# macOS (Apple Silicon only -- Intel is out of Apple's own support window, see
# docs/maintainer/macos-completion-ledger.md) and Windows amd64 binaries.
# Deliberately separate from release-binaries/packages: those build the
# mature, signed Linux APT/RPM/Arch/Alpine pipeline that real users already
# depend on, and this target must never be able to break it.
cross-platform-binaries:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -buildvcs=false -ldflags='$(LDFLAGS)' -o dist/lasa-$(VERSION)-darwin-arm64 ./cmd/lasa
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -ldflags='$(LDFLAGS)' -o dist/lasa-$(VERSION)-windows-amd64.exe ./cmd/lasa
	cd dist && sha256sum lasa-$(VERSION)-darwin-arm64 lasa-$(VERSION)-windows-amd64.exe > CROSS_PLATFORM_SHA256SUMS
cross-platform-packages: cross-platform-binaries
	bash scripts/package-cross-platform.sh $(VERSION)
distribution-dry-run:
	bash scripts/distribution-dry-run.sh $(VERSION)
print-version:
	@printf '%s\n' '$(VERSION)'
clean:
	rm -rf bin dist
