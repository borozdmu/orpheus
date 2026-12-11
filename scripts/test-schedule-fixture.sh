#!/usr/bin/env bash
# Provision synthetic files on a disposable Linux CI runner only.
# Usage: bash scripts/test-schedule-fixture.sh /absolute/path/to/orpheus "$GITHUB_ENV"
set -euo pipefail
binary=${1:?compiled test binary required}
env_output=${2:?CI environment output file required}
[[ $binary = /* && -x $binary && $(id -u) != 0 ]]
group=$(id -g)
[[ $group != 0 ]]
dir=$(sudo mktemp -d /opt/orpheus-schedule-ci.XXXXXXXX)
sudo chown "root:$group" "$dir"
sudo chmod 0750 "$dir"

# Exercise actual root-only, exclusive, non-disclosing generation. The keys
# for this test are never passed to any environment or printed.
if "$binary" generate-schedule-key "$dir/no-root" "$group" ci-test 1; then
  echo 'non-root generator unexpectedly succeeded' >&2; exit 1
fi
meta=$(sudo "$binary" generate-schedule-key "$dir/generated" "$group" ci-test 1)
[[ $meta = '{"key_id":"ci-test","epoch":1}' ]]
[[ $(stat -c '%u:%g:%a:%s:%h' "$dir/generated") = "0:$group:640:64:1" ]]
sudo "$binary" generate-schedule-key "$dir/generated-second" "$group" ci-next 2 >/dev/null
if cmp -s "$dir/generated" "$dir/generated-second"; then
  echo 'generated keys unexpectedly equal' >&2; exit 1
fi
if sudo "$binary" generate-schedule-key "$dir/generated" "$group" ci-test 1; then
  echo 'generator overwrote an existing key' >&2; exit 1
fi
sudo ln -s "$dir/generated" "$dir/symlink"
if sudo "$binary" generate-schedule-key "$dir/symlink" "$group" ci-test 1; then
  echo 'generator followed a symlink' >&2; exit 1
fi
sudo install -d -m 0777 "$dir/writable"
if sudo "$binary" generate-schedule-key "$dir/writable/key" "$group" ci-test 1; then
  echo 'generator used an unsafe ancestor' >&2; exit 1
fi

# Fixed bytes are synthetic fixtures only. Protected key files use raw bytes.
put() { sudo install -o root -g "$group" -m 0640 /dev/stdin "$dir/$1"; }
printf '%040d' 0 | tr 0 s | put ordinary.key
printf '%040d' 0 | tr 0 p | put private.key
printf '%040d' 0 | tr 0 w | put bearer.key
printf '%040d' 0 | tr 0 r | put rotated.key
put anchor.json <<'EOF'
{"version":1,"bindings":[
  {"connector":"telegram","source":"bot","agent":"mark","policy_instance":"telegram","policy_channel_type":"telegram-private","policy_channel_id":"10","schedule_key_id":"schedule-test-ordinary","workspace_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","instance_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","generation_id":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","policy_agent":"mark","deployment_id":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","operator_binding_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"},
  {"connector":"telegram","source":"bot","agent":"mark","policy_instance":"telegram","policy_channel_type":"telegram-managed","policy_channel_id":"-70","schedule_key_id":"schedule-test-private","workspace_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","instance_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","generation_id":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","policy_agent":"mark","deployment_id":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","operator_binding_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"}
]}
EOF
sudo ln -s "$dir/ordinary.key" "$dir/key-link"
sudo install -m 0644 "$dir/ordinary.key" "$dir/key-public"
{
  printf 'ORPHEUS_TEST_SCHEDULE_ANCHOR=1\n'
  printf 'ORPHEUS_TEST_SCHEDULE_ANCHOR_FILE=%s/anchor.json\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_GID=%s\n' "$group"
  printf 'ORPHEUS_TEST_SCHEDULE_KEY_FILE=%s/ordinary.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_PRIVATE_KEY_FILE=%s/private.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_BEARER_KEY_FILE=%s/bearer.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_ROTATED_KEY_FILE=%s/rotated.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_UNSAFE=%s\n' "$dir"
} >> "$env_output"
