"""Unattested, offline schedule snapshot decoder; NOT an authorization API.

No network, authentication, nonce store, Provider ACL or route verification is
implemented. Returned records contain personal IDs; never log or expose them.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hmac
import json
import re
import uuid

MAX_BYTES = 1 << 20
TIME_FORMAT = '%Y-%m-%dT%H:%M:%S.%fZ'
HEX = re.compile(r'[a-f0-9]{64}\Z')
AGENT = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z\Z')

@dataclass(frozen=True, repr=False)
class Subject:
    namespace: str
    id: str
    principal_id: str
    bot_id: str | None

@dataclass(frozen=True, repr=False)
class Group:
    instance: str
    team_id: str
    revision: str

@dataclass(frozen=True, repr=False)
class Audience:
    kind: str
    instance: str
    channel_id: str
    channel_type: str
    complete: bool
    groups: tuple[Group, ...]

@dataclass(frozen=True, repr=False)
class Side:
    actor: Subject
    audience: Audience
    readers: tuple[Subject, ...]

@dataclass(frozen=True, repr=False)
class Unattested:
    schema: str
    request_id: str
    challenge: bytes = field(repr=False)
    purpose: str
    invocation_id: str
    credential_id: str
    assignment_digest: str = field(repr=False)
    agent: str
    session_profile: str
    local_retained: bool
    kind: str
    delivery: Side = field(repr=False)
    policy: Side = field(repr=False)
    observed_at: datetime
    expires_at: datetime

@dataclass(frozen=True, repr=False)
class Expectations:
    request_id: str
    challenge: bytes = field(repr=False)
    invocation_id: str
    credential_id: str
    assignment_digest: str = field(repr=False)
    now: datetime

def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('invalid snapshot')
        out[key] = value
    return out

def _keys(value, required):
    if type(value) is not dict or set(value) != set(required.split()):
        raise ValueError('invalid snapshot')

def _text(value):
    if type(value) is not str or not value or value.strip() != value:
        raise ValueError('invalid snapshot')
    if len(value.encode('utf8')) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('invalid snapshot')
    return value

def _principal(value):
    if type(value) is not str or not re.fullmatch(r'[1-9][0-9]{0,18}', value) or int(value) >= 2**63:
        raise ValueError('invalid snapshot')
    return value

def _uuid(value):
    if type(value) is not str or str(uuid.UUID(value)) != value or uuid.UUID(value).int == 0:
        raise ValueError('invalid snapshot')
    return value

def _subject(value, actor=False):
    _keys(value, 'namespace id principal_id bot_id')
    bot = value['bot_id']
    if bot is not None:
        _principal(bot)
        if actor:
            raise ValueError('invalid snapshot')
    return Subject(_text(value['namespace']), _text(value['id']), _principal(value['principal_id']), bot)

def _side(value):
    _keys(value, 'actor audience readers')
    raw = value['audience']
    _keys(raw, 'kind instance channel_id channel_type complete groups')
    if type(raw['kind']) is not str or type(raw['channel_type']) is not str or raw['complete'] is not True or type(raw['groups']) is not list or len(raw['groups']) > 1000:
        raise ValueError('invalid snapshot')
    if raw['kind'] == 'exact':
        if raw['channel_type'] not in ('P', 'D', 'G', 'telegram-managed', 'telegram-private', 'skillum-private') or raw['groups']:
            raise ValueError('invalid snapshot')
    elif raw['kind'] == 'team-current':
        if raw['channel_type'] != 'O' or not raw['groups']:
            raise ValueError('invalid snapshot')
    else:
        raise ValueError('invalid snapshot')
    groups = []
    for item in raw['groups']:
        _keys(item, 'instance team_id revision')
        groups.append(Group(_text(item['instance']), _text(item['team_id']), _text(item['revision'])))
    if len({(g.instance, g.team_id) for g in groups}) != len(groups):
        raise ValueError('invalid snapshot')
    audience = Audience(raw['kind'], _text(raw['instance']), _text(raw['channel_id']), raw['channel_type'], True, tuple(groups))
    if type(value['readers']) is not list or not 1 <= len(value['readers']) <= 1000:
        raise ValueError('invalid snapshot')
    readers = tuple(_subject(r) for r in value['readers'])
    actor = _subject(value['actor'], actor=True)
    if actor not in readers or len({(r.namespace, r.id) for r in readers}) != len(readers) or len({r.principal_id for r in readers}) != len(readers):
        raise ValueError('invalid snapshot')
    return Side(actor, audience, readers)

def _time(value):
    if type(value) is not str or not TIME.fullmatch(value):
        raise ValueError('invalid snapshot')
    date = datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    if date.year < 1000 or date.strftime(TIME_FORMAT) != value:
        raise ValueError('invalid snapshot')
    return date

def _valid_unicode_escapes(raw):
    """Reject lone UTF-16 surrogates, while permitting pairs and escaped slashes."""
    inside = False
    index = 0
    while index < len(raw):
        byte = raw[index]
        if not inside:
            if byte == 34:
                inside = True
        elif byte == 34:
            inside = False
        elif byte == 92:
            index += 1
            if index >= len(raw):
                return False
            if raw[index] == 117:  # JSON's lower-case u escape
                if index + 4 >= len(raw):
                    return False
                chunk = raw[index + 1:index + 5]
                if not re.fullmatch(rb'[0-9a-fA-F]{4}', chunk):
                    return False
                code = int(chunk, 16)
                index += 4
                if 0xdc00 <= code <= 0xdfff:
                    return False
                if 0xd800 <= code <= 0xdbff:
                    if index + 6 >= len(raw) or raw[index + 1:index + 3] != b'\\u':
                        return False
                    low = raw[index + 3:index + 7]
                    if not re.fullmatch(rb'[0-9a-fA-F]{4}', low) or not 0xdc00 <= int(low, 16) <= 0xdfff:
                        return False
                    index += 6
        index += 1
    return not inside


def decode(raw):
    """Return syntactically valid Unattested data, never trusted authority."""
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES or not _valid_unicode_escapes(raw):
            raise ValueError('invalid snapshot')
        value = json.loads(raw.decode('utf8', errors='strict'), object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid snapshot')))
        _keys(value, 'schema request_id challenge purpose invocation_id credential_id assignment_digest agent session_profile local_retained kind delivery policy observed_at expires_at')
        challenge = value['challenge']
        digest = value['assignment_digest']
        if (value['schema'] != 'schedule_assignment.v1' or value['purpose'] != 'schedule_assignment'
                or type(challenge) is not str or not HEX.fullmatch(challenge) or not any(bytes.fromhex(challenge))
                or type(digest) is not str or not HEX.fullmatch(digest)
                or type(value['agent']) is not str or not AGENT.fullmatch(value['agent'])
                or type(value['local_retained']) is not bool or value['kind'] not in ('ordinary', 'private_group')):
            raise ValueError('invalid snapshot')
        observed, expires = _time(value['observed_at']), _time(value['expires_at'])
        if not observed < expires or expires - observed > timedelta(seconds=60):
            raise ValueError('invalid snapshot')
        return Unattested('schedule_assignment.v1', _uuid(value['request_id']), bytes.fromhex(challenge),
                          value['purpose'], _uuid(value['invocation_id']), _uuid(value['credential_id']), digest,
                          value['agent'], _text(value['session_profile']), value['local_retained'], value['kind'],
                          _side(value['delivery']), _side(value['policy']), observed, expires)
    except Exception:
        pass
    # Stable error; do not chain potentially sensitive parser exceptions.
    raise ValueError('invalid schedule snapshot')

def correlate(value, expected):
    """Check request echo and time only. Does not authenticate or consume a nonce."""
    try:
        if (type(value) is not Unattested or type(expected) is not Expectations
                or type(expected.challenge) is not bytes or len(expected.challenge) != 32 or not any(expected.challenge)
                or type(expected.assignment_digest) is not str or not HEX.fullmatch(expected.assignment_digest)
                or not all(_uuid(v) for v in (expected.request_id, expected.invocation_id, expected.credential_id))
                or type(expected.now) is not datetime or expected.now.tzinfo is None
                or not hmac.compare_digest(value.challenge, expected.challenge)
                or not hmac.compare_digest(value.assignment_digest, expected.assignment_digest)
                or (value.request_id, value.invocation_id, value.credential_id) != (expected.request_id, expected.invocation_id, expected.credential_id)
                or value.observed_at - expected.now > timedelta(seconds=5) or expected.now >= value.expires_at):
            raise ValueError('invalid snapshot')
        return None
    except Exception:
        pass
    raise ValueError('invalid schedule snapshot')
