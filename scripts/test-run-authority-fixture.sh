#!/usr/bin/env bash
# Disposable hosted Linux only. Requires the synthetic schedule and loopback PG fixture.
set -euo pipefail
[[ $(uname -s) = Linux && $(id -u) != 0 ]]
: "${RUNNER_TEMP:?test binary staging directory required}"
: "${TEST_DATABASE_URL:?synthetic PostgreSQL URL required}"

# Build without privilege. Every assertion runs in separate, non-root Core and
# Provider test processes except for synthetic fixture provisioning.
go test -race -c -tags=authorityfixture -o "$RUNNER_TEMP/run-authority.test" ./cmd/orpheus
go test -race -c -tags=integration,schedulefixture,authorityfixture \
  -o "$RUNNER_TEMP/run-authority-postgres.test" ./internal/httpserver

fixture_bin=$(sudo -n mktemp -d /var/lib/orpheus-authority-bin.XXXXXXXX)
[[ $fixture_bin =~ ^/var/lib/orpheus-authority-bin\.[A-Za-z0-9]+$ ]]
trap 'sudo -n rm -rf -- "$fixture_bin"' EXIT
sudo -n chmod 0755 "$fixture_bin"
sudo -n install -m 0555 -- "$RUNNER_TEMP/run-authority.test" "$RUNNER_TEMP/run-authority-postgres.test" "$fixture_bin"

# Pass only explicit fixture variables, not the runner's inherited environment.
vars=("PATH=/usr/bin:/bin" "HOME=$fixture_bin" "TEST_DATABASE_URL=$TEST_DATABASE_URL"
  "ORPHEUS_AUTHORITY_SIGNED_UID=$(id -u)" "ORPHEUS_AUTHORITY_SIGNED_TEST_BINARY=$fixture_bin/run-authority-postgres.test")
for key in ${!ORPHEUS_TEST_SCHEDULE_@} ORPHEUS_SCHEDULE_PRIVATE_GIDS; do
  vars+=("$key=${!key}")
done
sudo -n env -i "${vars[@]}" "$fixture_bin/run-authority.test" \
  -test.v -test.count=1 -test.run='^TestRunAuthorityLinux(Activation|MutualTLS|SignedPostgres)$'
