#!/usr/bin/env bash
set -euo pipefail

readonly UPSTREAM_TAG=v1.19.35
readonly UPSTREAM_SHA=af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0
readonly STCVRC_SHA=05feeeb440195ba33f499389aaa6229ed455a769
readonly GO_SHA256=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5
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
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GIT_TERMINAL_PROMPT=0

curl --fail --location --proto '=https' --retry 2 --max-time 120 --silent --show-error \
  https://go.dev/dl/go1.26.10.linux-amd64.tar.gz -o "$work/go.tar.gz"
printf '%s  %s\n' "$GO_SHA256" "$work/go.tar.gz" | sha256sum --check --status
tar -xzf "$work/go.tar.gz" -C "$work"
export PATH="$work/go/bin:$PATH"
go version | tee "$work/go-version"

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
done

readonly STANDARD_TEST_PATTERN='^Test(.*Rekey.*|.*Renegotiate.*|.*SoftReset.*|DataLockProtectsDataChannelSwap|Lzo1xSafe)$'
readonly PUSH_TEST_PATTERN='^TestCompareInitialHandshakeRetriesDeferredPush$'
summary="$work/comparison.md"
{
  printf '## OpenVPN source-level test comparison\n\n'
  printf 'Go: %s\n\n' "$(cat "$work/go-version")"
  printf 'Flags: -p=2 -mod=readonly -tags=with_gvisor -trimpath -buildvcs=false; count=1\n\n'
  printf '| Product | Exact source SHA | Standard Go tests | TLS PUSH test | Silent PUSH retry | AUTH_PENDING retry | Continuation stop |\n'
  printf '|---|---|---|---|---|---|---|\n'
} > "$summary"

overall_status=0
for variant in upstream stcvrc; do
  standard_log="$work/$variant-standard-tests.log"
  set +e
  (
    cd "$work/$variant"
    timeout 180s go test -v -count=1 -timeout=2m "${TEST_FLAGS[@]}" \
      -run "$STANDARD_TEST_PATTERN" ./transport/openvpn
  ) > "$standard_log" 2>&1
  status=$?
  set -e
  cat "$standard_log"
  if (( status == 0 )); then
    standard_suite=PASS
  else
    standard_suite=FAIL
    overall_status=1
  fi
  if ! grep -Eq '^--- (PASS|FAIL): Test.*(Rekey|Renegotiate|SoftReset)' "$standard_log" ||
     ! grep -Eq '^--- (PASS|FAIL): TestDataLockProtectsDataChannelSwap' "$standard_log" ||
     ! grep -Eq '^--- (PASS|FAIL): TestLzo1xSafe' "$standard_log"; then
    standard_suite=INVALID
    overall_status=1
  fi
  printf '%s standard OpenVPN tests: %s\n' "$variant" "$standard_suite"
  printf '%s\n' "$standard_suite" > "$work/$variant-standard.status"
done
for variant in upstream stcvrc; do
  if [[ "$variant" == upstream ]]; then
    label='Mihomo v1.19.35'
    sha="$UPSTREAM_SHA"
  else
    label='STCVRC main'
    sha="$STCVRC_SHA"
  fi
  if [[ "$variant" == upstream ]]; then
    adapter="$HERE/mihomo_adapter_test.go"
  else
    adapter="$HERE/stcvrc_adapter_test.go"
  fi
  install -m 0644 "$HERE/push_retry_test.go" \
    "$work/$variant/transport/openvpn/compare_push_retry_test.go"
  install -m 0644 "$adapter" \
    "$work/$variant/transport/openvpn/compare_adapter_test.go"
  log="$work/$variant-tests.log"
  set +e
  (
    cd "$work/$variant"
    timeout 180s go test -v -count=1 -timeout=2m "${TEST_FLAGS[@]}" \
      -run "$PUSH_TEST_PATTERN" ./transport/openvpn
  ) > "$log" 2>&1
  status=$?
  set -e
  cat "$log"
  if (( status == 0 )); then suite=PASS; else suite=FAIL; overall_status=1; fi
  if ! grep -Fq -- '--- PASS: TestCompareInitialHandshakeRetriesDeferredPush' "$log"; then
    suite=INVALID
    overall_status=1
  fi

  behavior=()
  for case in silent auth-pending continuation; do
    test_name="TestCompareInitialHandshakeRetriesDeferredPush/$case"
    if ! grep -Fq "=== RUN   $test_name" "$log" ||
       ! grep -Fq -- "--- PASS: $test_name" "$log"; then
      behavior+=(INVALID)
      suite=INVALID
      overall_status=1
    elif grep -Fq "OPENVPN_COMPARE_BEHAVIOR_FAIL case=$case:" "$log"; then
      behavior+=(FAIL)
    else
      behavior+=(PASS)
    fi
  done
  printf '| %s | %s | %s | %s | %s | %s | %s |\n' \
    "$label" "$sha" "$(cat "$work/$variant-standard.status")" "$suite" \
    "${behavior[0]}" "${behavior[1]}" "${behavior[2]}" >> "$summary"
done

cat "$summary"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "$summary" >> "$GITHUB_STEP_SUMMARY"
fi
exit "$overall_status"
