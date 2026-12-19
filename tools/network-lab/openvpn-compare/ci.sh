#!/usr/bin/env bash
set -euo pipefail

readonly UPSTREAM_TAG=v1.19.35
readonly UPSTREAM_SHA=af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0
readonly STCVRC_SHA=05feeeb440195ba33f499389aaa6229ed455a769
readonly GO_SHA256=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5
readonly -a BUILD_FLAGS=(-p=2 -mod=readonly -tags=with_gvisor -trimpath -buildvcs=false)
readonly -a TEST_FLAGS=(-p=2 -mod=readonly -tags=with_gvisor -trimpath -buildvcs=false)

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/openvpn-product-compare.XXXXXXXX")"
cleanup() {
  status=$?
  trap - EXIT
  if [[ -x "$work/go/bin/go" && -d "$work/gopath/pkg/mod" ]]; then
    GOTOOLCHAIN=local GOWORK=off GOPATH="$work/gopath" GOMODCACHE="$work/gopath/pkg/mod" \
      "$work/go/bin/go" clean -modcache || status=1
  fi
  rm -rf -- "$work" || status=1
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$work/tmp"
export TMPDIR="$work/tmp" GOTMPDIR="$work/tmp"
export GOTOOLCHAIN=local GOWORK=off GOTELEMETRY=off CGO_ENABLED=0
export GOOS=linux GOARCH=amd64 GOAMD64=v1 GOFLAGS='' GOEXPERIMENT=''
export GOPATH="$work/gopath" GOCACHE="$work/gocache" GOMODCACHE="$work/gopath/pkg/mod"
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GIT_TERMINAL_PROMPT=0 PYTHONDONTWRITEBYTECODE=1

python3 -m unittest discover -s "$HERE" -p 'test_*.py' -v

curl --fail --location --proto '=https' --retry 2 --max-time 120 --silent --show-error \
  https://go.dev/dl/go1.26.10.linux-amd64.tar.gz -o "$work/go.tar.gz"
printf '%s  %s\n' "$GO_SHA256" "$work/go.tar.gz" | sha256sum --check --status
tar -xzf "$work/go.tar.gz" -C "$work"
export PATH="$work/go/bin:$PATH"
go version | tee "$work/go-version"
dpkg-query -W -f='${Package} ${Version}\n' openvpn openssl iproute2 | tee "$work/server-dependencies"
openvpn --version | sed -n '1p' | tee "$work/openvpn-version"

for variant in upstream stcvrc; do
  if [[ "$variant" == upstream ]]; then
    repo=https://github.com/MetaCubeX/mihomo.git
    sha="$UPSTREAM_SHA"
  else
    repo=https://github.com/smart-tinker/stcvrc.git
    sha="$STCVRC_SHA"
  fi
  git init --quiet "$work/$variant"
  git -C "$work/$variant" remote add origin "$repo"
  if [[ "$variant" == upstream ]]; then
    git -C "$work/$variant" fetch --quiet --depth=1 origin \
      "refs/tags/$UPSTREAM_TAG:refs/tags/$UPSTREAM_TAG"
    tag_sha="$(git -C "$work/$variant" rev-parse "refs/tags/$UPSTREAM_TAG^{commit}")"
    printf 'Verified upstream tag %s commit: %s\n' "$UPSTREAM_TAG" "$tag_sha"
    test "$tag_sha" = "$UPSTREAM_SHA"
  fi
  git -C "$work/$variant" fetch --quiet --depth=1 --no-tags origin "$sha"
  git -C "$work/$variant" checkout --quiet --detach FETCH_HEAD
  actual_sha="$(git -C "$work/$variant" rev-parse HEAD)"
  test "$actual_sha" = "$sha"
  printf '%s exact source SHA: %s\n' "$variant" "$actual_sha"
  printf '%s\n' "$actual_sha" > "$work/$variant-source.sha"
  (
    cd "$work/$variant"
    timeout 600s go build "${BUILD_FLAGS[@]}" -o "$work/$variant-core" .
  )
  test -x "$work/$variant-core"
  sha256sum "$work/$variant-core" | tee "$work/$variant-binary.sha256"
done

for variant in upstream stcvrc; do
  install -m 0644 "$HERE/push_retry_test.go" \
    "$work/$variant/transport/openvpn/compare_push_retry_test.go"
  set +e
  (
    cd "$work/$variant"
    timeout 120s go test -json "${TEST_FLAGS[@]}" \
      -run '^TestCompareInitialHandshakeRetriesDeferredPush$' ./transport/openvpn
  ) > "$work/$variant-push.jsonl" 2>&1
  status=$?
  set -e
  printf '%s\n' "$status" > "$work/$variant-push.status"
  cat "$work/$variant-push.jsonl"
  (cd "$work/$variant"; timeout 90s go mod verify)

  for scenario in idle idle-local idle-lzo rekey; do
    set +e
    sudo timeout 150s unshare --net -- python3 "$HERE/lab.py" \
      --namespace-parent "$(readlink /proc/self/ns/net)" \
      --core "$work/$variant-core" --scenario "$scenario" \
      --output "$work/$variant-$scenario.json" \
      > "$work/$variant-$scenario.log" 2>&1
    status=$?
    set -e
    printf '%s\n' "$status" > "$work/$variant-$scenario.status"
    cat "$work/$variant-$scenario.log"
  done
done

python3 "$HERE/report.py" "$work" | tee -a "$GITHUB_STEP_SUMMARY"
