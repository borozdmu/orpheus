#!/usr/bin/env bash
# Disposable hosted Linux only. Requires the synthetic schedule and loopback PG fixture.
set -euo pipefail
[[ $(uname -s) = Linux && $(id -u) != 0 ]]
: "${RUNNER_TEMP:?test binary staging directory required}"
: "${TEST_DATABASE_URL:?synthetic PostgreSQL URL required}"

: "${ORPHEUS_TEST_SCHEDULE_UNSAFE:?synthetic protected files required}"
: "${ORPHEUS_TEST_SCHEDULE_GROUPS:?fixture group list required}"
: "${ORPHEUS_TEST_SCHEDULE_GID:?operator group required}"

# Check Python/OpenSSL interoperability as the unprivileged runner, then
# build the isolated Core and Provider subprocess fixtures without privilege.
go test -race -count=1 -tags=authorityfixture -run '^TestPinnedPythonClientTLS$' ./internal/runauthoritytls
go test -race -c -o "$RUNNER_TEMP/operator-file.test" ./internal/operatorfile
go test -race -c -tags=authorityfixture -o "$RUNNER_TEMP/run-authority.test" ./cmd/orpheus
go test -race -c -tags=integration,schedulefixture,authorityfixture \
  -o "$RUNNER_TEMP/run-authority-postgres.test" ./internal/httpserver

fixture_bin=$(sudo -n mktemp -d /var/lib/orpheus-authority-bin.XXXXXXXX)
fixture_identity() {
  local resolved owner
  [[ $fixture_bin =~ ^/var/lib/orpheus-authority-bin\.[A-Za-z0-9]+$ && -d $fixture_bin && ! -L $fixture_bin ]] || return 1
  resolved=$(realpath -e -- "$fixture_bin") || return 1
  [[ $resolved == "$fixture_bin" ]] || return 1
  owner=$(stat -c '%u' -- "$fixture_bin") || return 1
  [[ $owner == 0 ]] || return 1
  stat -c '%d:%i' -- "$fixture_bin"
}
original_identity=$(fixture_identity)
readonly fixture_bin original_identity
cleanup_fixture() {
  local current_identity
  if ! current_identity=$(fixture_identity) || [[ $current_identity != "$original_identity" ]]; then
    printf '%s\n' 'Refusing to remove a changed authority fixture directory.' >&2
    return 1
  fi
  sudo -n rm -rf -- "$fixture_bin"
}
trap cleanup_fixture EXIT
sudo -n chmod 0755 "$fixture_bin"
sudo -n install -m 0555 -- "$RUNNER_TEMP/operator-file.test" "$RUNNER_TEMP/run-authority.test" "$RUNNER_TEMP/run-authority-postgres.test" "$fixture_bin"

# Pass only explicit fixture variables, not the runner's inherited environment.
vars=("PATH=/usr/bin:/bin" "HOME=$fixture_bin" "TEST_DATABASE_URL=$TEST_DATABASE_URL"
  "ORPHEUS_AUTHORITY_SIGNED_UID=$(id -u)" "ORPHEUS_AUTHORITY_SIGNED_TEST_BINARY=$fixture_bin/run-authority-postgres.test")
for key in ${!ORPHEUS_TEST_SCHEDULE_@} ORPHEUS_SCHEDULE_PRIVATE_GIDS; do
  vars+=("$key=${!key}")
done
# Both tests skip in ordinary checkouts. Use the protected fixtures as
# the unprivileged runner with the same synthetic groups as the Core tests.
run_file_test() {
  sudo -n env -i PATH=/usr/bin:/bin HOME="$fixture_bin" \
    "ORPHEUS_TEST_SCHEDULE_UNSAFE=$ORPHEUS_TEST_SCHEDULE_UNSAFE" \
    "ORPHEUS_TEST_SCHEDULE_GID=$ORPHEUS_TEST_SCHEDULE_GID" \
    "ORPHEUS_SCHEDULE_PRIVATE_GIDS=$ORPHEUS_SCHEDULE_PRIVATE_GIDS" \
    setpriv --reuid="$(id -u)" --regid="$(id -g)" --groups="$ORPHEUS_TEST_SCHEDULE_GROUPS" \
    "$fixture_bin/$1" -test.v -test.count=1 -test.run="^$2$"
}
run_file_test operator-file.test TestOperatorFileFixture
run_file_test run-authority.test TestRealSharedTenantScheduleIsolation

sudo -n env -i "${vars[@]}" "$fixture_bin/run-authority.test" \
  -test.v -test.count=1 -test.run='^TestRunAuthorityLinux(Activation|MutualTLS|SignedPostgres)$'
