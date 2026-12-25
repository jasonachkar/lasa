#!/usr/bin/env bash
# Exercise the portable Darwin code on Linux and compile the macOS-only paths.
# The resulting Mach-O binaries require a real Mac to run.
set -euo pipefail
cd "$(dirname "$0")/.."

image=golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
modules=$(mktemp -d)
trap 'rm -rf "$modules"' EXIT
common=(
  --rm --read-only --user "$(id -u):$(id -g)"
  --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:exec
  -e HOME=/tmp -e GOPATH=/tmp/go -e GOMODCACHE=/modules -e GOTOOLCHAIN=local
  --workdir /src
)

# Keep network access confined to fetching the checksummed dependencies.
docker run "${common[@]}" -e GOFLAGS=-modcacherw \
  --mount "type=bind,src=$PWD/go.mod,dst=/src/go.mod,readonly" \
  --mount "type=bind,src=$PWD/go.sum,dst=/src/go.sum,readonly" \
  --mount "type=bind,src=$modules,dst=/modules" \
  "$image" go mod download

docker run "${common[@]}" --network none -e GOPROXY=off -e GOFLAGS=-buildvcs=false \
  --mount "type=bind,src=$modules,dst=/modules,readonly" \
  --mount "type=bind,src=$PWD,dst=/src,readonly" \
  "$image" bash -euo pipefail -c '
    echo "Running portable Darwin tests on $(go env GOOS)/$(go env GOARCH)"
    go test -race -count=1 ./internal/authz/darwin ./internal/collector/darwin ./internal/platform/darwin
    go test -race -count=1 -run "Darwin|MacOS|Apple" ./internal/assessment ./internal/graph ./internal/vuln

    echo "Vetting and compiling macOS code and tests for Apple Silicon"
    export GOOS=darwin GOARCH=arm64 CGO_ENABLED=0
    go vet ./...
    go test -c -o /dev/null ./...
    go build -trimpath -o /tmp/lasa ./cmd/lasa
    go version -m /tmp/lasa > /tmp/build-info
    grep "GOOS=darwin$" /tmp/build-info
    grep "GOARCH=arm64$" /tmp/build-info
  '
