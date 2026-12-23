#!/usr/bin/env bash
# Provision synthetic files on a disposable Linux CI runner only.
# Usage: bash scripts/test-schedule-fixture.sh /absolute/path/to/orpheus "$GITHUB_ENV"
set -Eeuo pipefail
# Do not print commands, fixture values, key bytes, or captured CLI output.
stage=arguments
trap 'rc=$?; printf "schedule fixture failed: stage=%s line=%s status=%s\n" "$stage" "$LINENO" "$rc" >&2' ERR
binary=${1:?compiled test binary required}
env_output=${2:?CI environment output file required}
[[ $binary = /* && -x $binary && $(id -u) != 0 ]]
group=$(id -g)
[[ $group != 0 ]]
# Numeric synthetic groups: no group or user database changes on the runner.
ordinary_gid=58601
private_gid=58602
b_gid=58603
b_anchor_gid=58617
c_gid=58604
d_gid=58605
e_gid=58606
# Check the actual runner hierarchy before invoking the key generator. The
# generator still enforces the root-owned, no-follow policy independently.
check_ancestors() {
  local ancestor metadata owner mode
  for ancestor in "$@"; do
    [[ -d $ancestor && ! -L $ancestor ]]
    metadata=$(stat -c '%u %a' -- "$ancestor")
    read -r owner mode <<< "$metadata"
    printf 'schedule fixture ancestor: %s owner=%s mode=%s\n' "$ancestor" "$owner" "$mode"
    [[ $owner = 0 && $mode =~ ^[0-7]{3,4}$ ]]
    (( (8#$mode & 0022) == 0 ))
  done
}
stage=check-protected-ancestors
check_ancestors / /var /var/lib
stage=create-protected-directory
dir=$(sudo mktemp -d /var/lib/orpheus-schedule-ci.XXXXXXXX)
sudo chown "root:$group" "$dir"
sudo chmod 0755 "$dir"

# Exercise actual root-only, exclusive, non-disclosing generation. The keys
# for this test are never passed to any environment or printed.
stage=deny-unprivileged-generator
if "$binary" generate-schedule-key "$dir/no-root" "$group" ci-test 1 >/dev/null; then
  echo 'non-root generator unexpectedly succeeded' >&2; exit 1
fi
stage=generate-key
meta=$(sudo "$binary" generate-schedule-key "$dir/generated" "$group" ci-test 1)
stage=check-key-public-metadata
[[ $meta = '{"key_id":"ci-test","epoch":1}' ]]
stage=check-key-ownership-mode-and-size
key_stat=$(stat -c '%u:%g:%a:%s:%h' "$dir/generated")
[[ $key_stat = "0:$group:640:64:1" ]]
stage=generate-independent-key
sudo "$binary" generate-schedule-key "$dir/generated-second" "$group" ci-next 2 >/dev/null
stage=compare-generated-keys
cmp_status=0
cmp -s "$dir/generated" "$dir/generated-second" || cmp_status=$?
# GNU cmp: 1 = different, 0 = identical, >1 = failed to compare.
[[ $cmp_status == 1 ]]
stage=deny-writes-to-existing-or-unsafe-paths
if sudo "$binary" generate-schedule-key "$dir/generated" "$group" ci-test 1; then
  echo 'generator overwrote an existing key' >&2; exit 1
fi
sudo ln -s "$dir/generated" "$dir/generator-link"
if sudo "$binary" generate-schedule-key "$dir/generator-link" "$group" ci-test 1; then
  echo 'generator followed a symlink' >&2; exit 1
fi
sudo install -d -m 0777 "$dir/writable"
if sudo "$binary" generate-schedule-key "$dir/writable/key" "$group" ci-test 1; then
  echo 'generator used an unsafe ancestor' >&2; exit 1
fi

# Fixed bytes are synthetic fixtures only. Protected key files use raw bytes.
stage=write-purpose-key-fixtures
put() {
  # Install an empty protected file, then stream the fixture without putting
  # its bytes in arguments or relying on install to copy a pipe on /dev/stdin.
  sudo install -o root -g "${2:-$group}" -m 0640 /dev/null "$dir/$1"
  sudo tee "$dir/$1" >/dev/null
}
printf '%040d' 0 | tr 0 s | put ordinary.key "$ordinary_gid"
printf '%040d' 0 | tr 0 p | put private.key "$private_gid"
printf '%040d' 0 | tr 0 w | put bearer.key "$ordinary_gid"
printf '%040d' 0 | tr 0 r | put rotated.key "$ordinary_gid"
# These two keys belong to different connectors/routes within the same tenant.
# Give each synthetic connector a different UID and only its own primary GID.
check_connector() {
  local uid=$1 connector_gid=$2 own=$3 foreign=$4
  sudo setpriv --reuid="$uid" --regid="$connector_gid" --clear-groups \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
    sh -c 'dd if="$1" of=/dev/null bs=1 count=1 status=none && ! dd if="$2" of=/dev/null bs=1 count=1 status=none 2>/dev/null' sh "$own" "$foreign"
}
stage=check-within-tenant-key-isolation
check_connector 58611 "$ordinary_gid" "$dir/ordinary.key" "$dir/private.key"
check_connector 58612 "$private_gid" "$dir/private.key" "$dir/ordinary.key"
stage=write-protected-tenant-config-and-anchors
put anchor.json <<'EOF'
{"version":1,"bindings":[
  {"connector":"telegram","source":"bot","agent":"mark","policy_instance":"telegram","policy_channel_type":"telegram-private","policy_channel_id":"10","schedule_key_id":"schedule-test-ordinary","workspace_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","instance_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","generation_id":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","policy_agent":"mark","deployment_id":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","operator_binding_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"},
  {"connector":"telegram","source":"bot","agent":"mark","policy_instance":"telegram","policy_channel_type":"telegram-managed","policy_channel_id":"-70","schedule_key_id":"schedule-test-private","workspace_id":"77777777-7777-4777-8777-777777777777","instance_id":"88888888-8888-4888-8888-888888888888","generation_id":"99999999-9999-4999-8999-999999999999","policy_agent":"mark","deployment_id":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","operator_binding_id":"66666666-6666-4666-8666-666666666666"}
]}
EOF
# Shared supervisor fixtures: a and b claim the same immutable operator
# identity with independent keys; c shares the deployment only. d shares a
# workspace, but e claims the exact instance with different generation/binding.
for tenant in a b c d e wrong-tenant symlink wrong-uid; do
  sudo install -d -o root -g "$group" -m 0755 "$dir/$tenant"
done
printf '%040d' 0 | tr 0 h | put healthy.key "$c_gid"
printf '%040d' 0 | tr 0 j | put shared-b.key "$b_gid"
python3 - "$dir" <<'PYFIX' | put shared-b-anchor.json "$b_anchor_gid"
import json, sys
with open(sys.argv[1] + '/anchor.json') as f:
    original = json.load(f)
entry = original['bindings'][0]
entry['schedule_key_id'] = 'another-key'
print(json.dumps({'version': 1, 'bindings': [entry]}))
PYFIX
python3 - "$dir" <<'PYFIX' | put shared-c-anchor.json
import json, sys
with open(sys.argv[1] + '/anchor.json') as f:
    original = json.load(f)
entry = original['bindings'][0]
entry.update(schedule_key_id='healthy-key', workspace_id='11111111-1111-4111-8111-111111111111', instance_id='22222222-2222-4222-8222-222222222222', generation_id='33333333-3333-4333-8333-333333333333', operator_binding_id='44444444-4444-4444-8444-444444444444')
print(json.dumps({'version': 1, 'bindings': [entry]}))
PYFIX
printf '{"tenant_id":"a","anchor_file":"%s/anchor.json","anchor_gid":"%s","secrets":{"schedule-test-ordinary":{"path":"%s/ordinary.key","signer_gid":"%s"},"schedule-test-private":{"path":"%s/private.key","signer_gid":"%s"}},"agent_profiles":{"mark":"default"}}' "$dir" "$group" "$dir" "$ordinary_gid" "$dir" "$private_gid" | put a/schedule.json
printf '{"tenant_id":"b","anchor_file":"%s/shared-b-anchor.json","anchor_gid":"%s","secrets":{"another-key":{"path":"%s/shared-b.key","signer_gid":"%s"}},"agent_profiles":{"mark":"default"}}' "$dir" "$b_anchor_gid" "$dir" "$b_gid" | put b/schedule.json
printf '{"tenant_id":"c","anchor_file":"%s/shared-c-anchor.json","anchor_gid":"%s","secrets":{"healthy-key":{"path":"%s/healthy.key","signer_gid":"%s"}},"agent_profiles":{"mark":"default"}}' "$dir" "$group" "$dir" "$c_gid" | put c/schedule.json
for tenant in d e; do
  case $tenant in
    d) char=k key_gid=$d_gid ;;
    e) char=m key_gid=$e_gid ;;
  esac
  printf '%040d' 0 | tr 0 "$char" | put "shared-$tenant.key" "$key_gid"
  python3 - "$dir" "$tenant" <<'PYFIX' | put "shared-$tenant-anchor.json"
import json, sys
with open(sys.argv[1] + '/anchor.json') as f:
    original = json.load(f)
tenant = sys.argv[2]
entry = original['bindings'][0]
entry['schedule_key_id'] = 'another-' + tenant
entry['generation_id'] = f'0000000{tenant}-0000-4000-8000-000000000001'
entry['operator_binding_id'] = f'0000000{tenant}-0000-4000-8000-000000000002'
if tenant == 'd':
    entry['instance_id'] = '0000000d-0000-4000-8000-000000000003'
print(json.dumps({'version': 1, 'bindings': [entry]}))
PYFIX
  printf '{"tenant_id":"%s","anchor_file":"%s/shared-%s-anchor.json","anchor_gid":"%s","secrets":{"another-%s":{"path":"%s/shared-%s.key","signer_gid":"%s"}},"agent_profiles":{"mark":"default"}}' "$tenant" "$dir" "$tenant" "$group" "$tenant" "$dir" "$tenant" "$key_gid" | put "$tenant/schedule.json"
done
# Test two separate tenants with the same synthetic UID but different
# supplementary groups. No connector gets Core's config or anchor group.
# Read via a subprocess so no sample key or metadata reaches stdout/stderr.
check_foreign_tenant() {
  local signer=$1 own=$2
  shift 2
  sudo setpriv --reuid=58613 --regid=58614 --groups="58615,$signer" \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
    sh -c 'dd if="$1" of=/dev/null bs=1 count=1 status=none 2>/dev/null || exit 1
      shift
      for foreign do
        if dd if="$foreign" of=/dev/null bs=1 count=1 status=none 2>/dev/null; then exit 1; fi
      done' sh "$own" "$@"
}
stage=check-cross-tenant-file-isolation
check_foreign_tenant "$ordinary_gid" "$dir/ordinary.key" "$dir/shared-b.key" "$dir/shared-b-anchor.json" "$dir/b/schedule.json"
check_foreign_tenant "$b_gid" "$dir/shared-b.key" "$dir/ordinary.key" "$dir/anchor.json" "$dir/a/schedule.json"
stage=write-unsafe-file-fixtures
sudo install -o root -g "$group" -m 0640 "$dir/a/schedule.json" "$dir/wrong-tenant/schedule.json"
sed 's/"tenant_id":"a"/"tenant_id":"wrong-uid"/' "$dir/a/schedule.json" | put wrong-uid/schedule.json
sudo chown "65534:$group" "$dir/wrong-uid/schedule.json"
sed 's/"tenant_id":"a"/"tenant_id":"symlink"/' "$dir/a/schedule.json" | put symlink-source.json
sudo ln -s "$dir/symlink-source.json" "$dir/symlink/schedule.json"
sudo ln -s "$dir/ordinary.key" "$dir/key-link"
sudo install -m 0644 "$dir/ordinary.key" "$dir/key-public"
stage=write-generic-retained-fixture
unicode_gid=58619
printf '%040d' 0 | tr 0 g | put unicode.key "$unicode_gid"
python3 - "$dir" <<'PYFIX' | put mixed-agent-anchor.json
import json, sys
with open(sys.argv[1] + '/anchor.json', encoding='utf-8') as f:
    original = json.load(f)
binding = dict(original['bindings'][1])
binding.update(agent='Проект α', policy_agent='Проект α', schedule_key_id='schedule-test-unicode', policy_instance='α' * 128,
               workspace_id='12121212-1212-4121-8121-121212121212', instance_id='13131313-1313-4131-8131-131313131313',
               generation_id='14141414-1414-4141-8141-141414141414', operator_binding_id='15151515-1515-4151-8151-151515151515')
original['bindings'].append(binding)
print(json.dumps(original, ensure_ascii=False))
PYFIX
python3 - "$dir" <<'PYFIX' | put mattermost-anchor.json
import json, sys
with open(sys.argv[1] + '/mixed-agent-anchor.json', encoding='utf-8') as f:
    binding = json.load(f)['bindings'][-1]
binding.update(connector='mattermost', agent='mark', policy_agent='mark', policy_instance='https://mattermost.example')
del binding['policy_channel_type'], binding['policy_channel_id']
print(json.dumps({'version': 2, 'bindings': [binding]}))
PYFIX
stage=check-worker-api-key-isolation
worker_gid=58621
api_credential_gid=58622
printf '%s' '{"fixture":"worker verification only"}' | put worker-verification.json "$worker_gid"
printf '%040d' 0 | tr 0 y | put api-private-hmac.key "$api_credential_gid"
printf '%040d' 0 | tr 0 z | put api-private-tls.key "$api_credential_gid"
check_connector 58623 "$worker_gid" "$dir/worker-verification.json" "$dir/api-private-hmac.key"
check_connector 58623 "$worker_gid" "$dir/worker-verification.json" "$dir/api-private-tls.key"
check_connector 58624 "$api_credential_gid" "$dir/api-private-hmac.key" "$dir/worker-verification.json"
stage=check-actual-api-key-bootstrap
preflight="$dir/check-worker-api-keys.py"
sudo install -o root -g root -m 0555 -- scripts/check-schedule-worker-key-isolation.py "$preflight"
sudo chmod 0440 "$dir/api-private-tls.key"
printf '{"run_authority":{"request_key_hex":"%064x","response_key_hex":"%064x","tls":{"key_path":"%s/api-private-tls.key"}}}' 1 2 "$dir" | put actual-api.json "$api_credential_gid"
printf '{"api_credential_gid":"%s"}' "$api_credential_gid" | put actual-worker.json "$worker_gid"
sudo python3 -I "$preflight" "$dir/actual-api.json" "$dir/actual-worker.json" 58623 "$worker_gid" -
# A worker manifest cannot make an invented API GID authoritative.
printf '{"api_credential_gid":"58626"}' | put wrong-worker-group.json "$worker_gid"
if sudo python3 -I "$preflight" "$dir/actual-api.json" "$dir/wrong-worker-group.json" 58623 "$worker_gid" -; then
  echo 'wrong worker-declared credential group accepted' >&2; exit 1
fi
if sudo python3 -I "$preflight" "$dir/actual-api.json" "$dir/actual-worker.json" 58623 "$worker_gid" "$api_credential_gid"; then
  echo 'actual worker API-group membership accepted' >&2; exit 1
fi
# Extended ACL giving the worker read access without changing the POSIX mode.
sudo python3 -I - "$dir/api-private-tls.key" <<'PYACL'
import os, struct, sys
entries = [(1, 4, 0xFFFFFFFF), (2, 4, 58623), (4, 4, 0xFFFFFFFF), (16, 4, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF)]
os.setxattr(sys.argv[1], 'system.posix_acl_access', struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *e) for e in entries))
PYACL
if sudo python3 -I "$preflight" "$dir/actual-api.json" "$dir/actual-worker.json" 58623 "$worker_gid" -; then
  echo 'extended API TLS key ACL accepted' >&2; exit 1
fi
stage=write-fulltext-witness-fixture
printf '%032d' 0 | tr 0 q | put fulltext-witness.key "$unicode_gid"
stage=publish-fixture-environment
{
  printf 'ORPHEUS_TEST_SCHEDULE_ANCHOR=1\n'
  printf 'ORPHEUS_TEST_SCHEDULE_ANCHOR_FILE=%s/anchor.json\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_MIXED_ANCHOR_FILE=%s/mixed-agent-anchor.json\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_MM_ANCHOR_FILE=%s/mattermost-anchor.json\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_UNICODE_KEY_FILE=%s/unicode.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_UNICODE_KEY_GID=%s\n' "$unicode_gid"
  printf 'ORPHEUS_TEST_SCHEDULE_FULLTEXT_WITNESS_FILE=%s/fulltext-witness.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_GID=%s\n' "$group"
  printf 'ORPHEUS_TEST_SCHEDULE_KEY_FILE=%s/ordinary.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_PRIVATE_KEY_FILE=%s/private.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_BEARER_KEY_FILE=%s/bearer.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_ROTATED_KEY_FILE=%s/rotated.key\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_UNSAFE=%s\n' "$dir"
  printf 'ORPHEUS_TEST_SCHEDULE_KEY_GID=%s\n' "$ordinary_gid"
  printf 'ORPHEUS_TEST_SCHEDULE_PRIVATE_KEY_GID=%s\n' "$private_gid"
  printf 'ORPHEUS_SCHEDULE_PRIVATE_GIDS=["58616"]\n'
  printf 'ORPHEUS_TEST_SCHEDULE_GROUPS=%s\n' "$(id -G | tr ' ' ','),$ordinary_gid,$private_gid,$b_gid,$b_anchor_gid,$c_gid,$d_gid,$e_gid,$unicode_gid"
} >> "$env_output"
