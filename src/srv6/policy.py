"""SRv6 policy intake: locator, segment list, preference and digest.

A policy record is a semicolon separated ``key=value`` list carrying the
policy name, the binding SID, the locator prefix, a comma separated segment
list, a preference and a digest.  Every segment must sit inside the locator
and no two neighbours may repeat.

All addresses are compared in their compressed canonical spelling.  The
``evaluate`` entry point walks the ordered stages parse, name, bsid,
locator, seglist, digest, state and settle; a failed stage returns the
markers already established and never rolls a published marker back.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re

VERSION = "1"
MAX_FIELDS = 6
MAX_SEGMENTS = 10
MIN_PLEN = 32
MAX_PLEN = 64
MIN_PREF = 1
MAX_PREF = 65535
MAX_NAME = 32
DIGEST_LEN = 64
STATES = ("idle", "programmed", "withdrawn", "failed")
EVENTS = ("program", "withdraw", "fail", "reset")
TERMINAL = ("failed",)
_REQUIRED = ("name", "bsid", "locator", "seglist", "pref", "digest")
_HEX = set("0123456789abcdef")
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_DECIMAL = re.compile(r"^[0-9]+$")
_TRANSITIONS = {
    ("idle", "program"): "programmed",
    ("programmed", "withdraw"): "withdrawn",
    ("programmed", "fail"): "failed",
    ("withdrawn", "reset"): "idle",
}
_NEED_STATE = {"program": ("idle",), "withdraw": ("programmed",),
               "fail": ("programmed",), "reset": ("withdrawn",)}
_ERROR = "invalid srv6 policy"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "name": None,
    "bsid": None,
    "locator": None,
    "segments": None,
    "digest_ok": False,
    "state": None,
}


def _strict_decimal(text):
    """Parse an ASCII decimal integer; leading zeros are rejected."""
    if not isinstance(text, str) or not _DECIMAL.match(text):
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    return int(text)


def normalize_ipv6(text):
    """Return the compressed canonical spelling of one IPv6 address.

    Bracketed notation, prefix slashes, zone ids and dotted-quad spelling
    (including IPv4-mixed notation) are not accepted; the result is always
    the lower-case compressed form.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if not value:
        raise ValueError(_ERROR)
    # A canonical IPv6 literal never carries any of these characters.
    if any(ch in value for ch in "[]%/") or "." in value:
        raise ValueError(_ERROR)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(_ERROR) from None
    if address.version != 6:
        raise ValueError(_ERROR)
    return str(address)


def parse_locator(text):
    """Return the canonical locator prefix.

    The prefix length must be 32..64 and the host bits must already be
    zero; the returned string is folded to canonical compressed form.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if not value or "/" not in value:
        raise ValueError(_ERROR)
    if any(ch in value for ch in "[]%") or "." in value:
        raise ValueError(_ERROR)
    try:
        # strict=True rejects any prefix whose host bits are non-zero.
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise ValueError(_ERROR) from None
    if network.version != 6:
        raise ValueError(_ERROR)
    if not MIN_PLEN <= network.prefixlen <= MAX_PLEN:
        raise ValueError(_ERROR)
    return str(network)


def parse_seglist(text, locator):
    """Return the canonical segment tuple.

    The list holds 1..10 comma separated addresses.  Adjacent repeats are
    forbidden while non-adjacent repeats are allowed, and every segment
    must lie inside the locator prefix; an out-of-prefix segment is a hard
    error rather than a warning.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    items = text.split(",")
    if not 1 <= len(items) <= MAX_SEGMENTS:
        raise ValueError(_ERROR)
    try:
        network = ipaddress.ip_network(locator, strict=False)
    except (ValueError, TypeError):
        raise ValueError(_ERROR) from None
    if network.version != 6:
        raise ValueError(_ERROR)
    segments = []
    for item in items:
        sid = normalize_ipv6(item)
        address = ipaddress.ip_address(sid)
        if address not in network:
            raise ValueError(_ERROR)
        segments.append(sid)
    for index in range(1, len(segments)):
        if segments[index] == segments[index - 1]:
            raise ValueError(_ERROR)
    return tuple(segments)


def _segments(text):
    """Parse and canonicalise the raw ``seglist`` value for a record."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    items = text.split(",")
    if not items:
        raise ValueError(_ERROR)
    return tuple(normalize_ipv6(item) for item in items)


def _name(text):
    """Validate the policy name: lower-case letter first, allowed chars."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if not _NAME.fullmatch(value):
        raise ValueError(_ERROR)
    return value


def parse_policy(text):
    """Split the policy record; enforce the envelope and scalar fields.

    The record is a semicolon separated ``key=value`` string with at most
    six fields, unique keys and all six required keys.  The preference is
    a bounded decimal without leading zeros and the digest is exactly 64
    hex characters.  Deep field semantics (name shape, address/prefix
    rules and segment list constraints) are checked by the staged intake
    pipeline and the dedicated ``parse_*`` helpers.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            # Tolerate an empty fragment such as a trailing separator.
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    pref = _strict_decimal(fields["pref"])
    if not MIN_PREF <= pref <= MAX_PREF:
        raise ValueError(_ERROR)
    digest = fields["digest"].lower()
    if len(digest) != DIGEST_LEN or not set(digest) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "name": fields["name"],
        "bsid": fields["bsid"],
        "locator": fields["locator"],
        "seglist": fields["seglist"],
        "segments": _segments(fields["seglist"]),
        "pref": pref,
        "digest": digest,
        "fields": tuple(sorted(seen)),
    }


def best_path(paths):
    """Return the winning candidate: highest preference, then fewest hops.

    Ties on both keys keep the first candidate that appeared.
    """
    if not isinstance(paths, (tuple, list)) or not paths:
        raise ValueError(_ERROR)
    chosen = None
    for path in paths:
        if not isinstance(path, dict):
            raise ValueError(_ERROR)
        if "pref" not in path or "segments" not in path:
            raise ValueError(_ERROR)
        if isinstance(path["pref"], bool) or not isinstance(path["pref"], int):
            raise ValueError(_ERROR)
        if not MIN_PREF <= path["pref"] <= MAX_PREF:
            raise ValueError(_ERROR)
        if not isinstance(path["segments"], (tuple, list)) or not path["segments"]:
            raise ValueError(_ERROR)
        segment_count = len(path["segments"])
        if chosen is None:
            chosen = path
            continue
        if path["pref"] > chosen["pref"]:
            chosen = path
        elif (path["pref"] == chosen["pref"]
              and segment_count < len(chosen["segments"])):
            chosen = path
    return chosen


def policy_digest(policy):
    """Return the SHA-256 digest covering name, bsid, locator, pref and SIDs.

    The preference participates explicitly and the segments are covered in
    their given order.  The serialisation is newline joined ``key=value``
    lines with one ``sid=`` line per segment.
    """
    parts = [
        "name=" + str(policy["name"]),
        "bsid=" + str(policy["bsid"]),
        "locator=" + str(policy["locator"]),
        "pref=" + str(policy["pref"]),
    ]
    parts.extend("sid=" + str(sid) for sid in policy["segments"])
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(policy, digest):
    """Return True only when the pinned digest equals the computed one.

    Comparison is case-insensitive but requires all 64 hex positions to
    match.  An empty or non-string digest is a caller error and raises; a
    malformed or mismatching digest returns False.
    """
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != DIGEST_LEN or not set(given) <= _HEX:
        return False
    expected = policy_digest(policy)
    return hmac.compare_digest(given, expected)


def srv6_step(state, event):
    """Return the successor state for one programming event.

    ``failed`` is terminal: every event is rejected there.  Unknown states
    or events and illegal transitions raise ValueError.
    """
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered acceptance stages and return one verdict dict.

    Stage order: parse, name, bsid, locator, seglist, digest, state and
    settle.  A failure returns immediately while retaining every marker
    already published by an earlier stage; the result is deterministic for
    the same record and context.
    """
    result = dict(_EMPTY)
    try:
        policy = parse_policy(text)
        state = ctx["state"]
        event = ctx["event"]
        digest = ctx["digest"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state

    result["stage"] = "name"
    result["reason"] = "bad_name"
    try:
        name = _name(policy["name"])
    except ValueError:
        return result
    result["name"] = name

    result["stage"] = "bsid"
    result["reason"] = "bad_bsid"
    try:
        bsid = normalize_ipv6(policy["bsid"])
    except ValueError:
        return result
    result["bsid"] = bsid

    result["stage"] = "locator"
    result["reason"] = "bad_locator"
    try:
        locator = parse_locator(policy["locator"])
    except ValueError:
        return result
    result["locator"] = locator

    result["stage"] = "seglist"
    result["reason"] = "bad_seglist"
    try:
        segments = parse_seglist(policy["seglist"], locator)
    except ValueError:
        return result
    result["segments"] = segments

    result["stage"] = "digest"
    result["reason"] = "unsigned"
    body = dict(policy, name=name, bsid=bsid, locator=locator, segments=segments)
    try:
        pinned = verify_digest(body, digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True

    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result

    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = srv6_step(state, event)
    except ValueError:
        return result
    result["state"] = settled

    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_FIELDS",
    "MAX_SEGMENTS",
    "MIN_PLEN",
    "MAX_PLEN",
    "MIN_PREF",
    "MAX_PREF",
    "MAX_NAME",
    "DIGEST_LEN",
    "STATES",
    "EVENTS",
    "TERMINAL",
    "normalize_ipv6",
    "parse_locator",
    "parse_seglist",
    "parse_policy",
    "best_path",
    "policy_digest",
    "verify_digest",
    "srv6_step",
    "evaluate",
]
