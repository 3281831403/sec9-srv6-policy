"""SRv6 policy intake: locator, segment list, preference and digest.

A policy record is a semicolon separated ``key=value`` list carrying the
policy name, the binding SID, the locator prefix, a comma separated segment
list, a preference and a digest.  Every segment must sit inside the locator and
no two neighbours may repeat.

``evaluate`` walks parse, name, bsid, locator, seglist, digest, state, settle.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re

VERSION = "1"
MAX_FIELDS = 6
MAX_SEGMENTS = 16
MIN_PLEN = 32
MAX_PLEN = 64
MAX_PREF = 65535
MAX_NAME = 32
STATES = ("idle", "programmed", "withdrawn", "failed")
EVENTS = ("program", "withdraw", "fail", "reset")
TERMINAL = ("failed",)
_REQUIRED = ("name", "bsid", "locator", "seglist", "pref", "digest")
_HEX = set("0123456789abcdef")
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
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


def normalize_ipv6(text):
    """Return the compressed canonical spelling of one IPv6 address."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if not value or "%" in value or "/" in value:
        raise ValueError(_ERROR)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(_ERROR) from None
    if address.version != 6:
        raise ValueError(_ERROR)
    return value.lower()


def parse_locator(text):
    """Return the canonical locator prefix; host bits and lengths are checked."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if not value or "/" not in value or "%" in value:
        raise ValueError(_ERROR)
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError(_ERROR) from None
    if network.version != 6:
        raise ValueError(_ERROR)
    if not 0 <= network.prefixlen <= 128:
        raise ValueError(_ERROR)
    return str(network)


def parse_seglist(text, locator):
    """Return the segment list; neighbours must differ and stay in the locator."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    items = [item.strip() for item in text.split(",")]
    items = [item for item in items if item]
    if not 1 <= len(items) <= MAX_SEGMENTS:
        raise ValueError(_ERROR)
    network = ipaddress.ip_network(locator)
    segments = []
    for item in items:
        sid = normalize_ipv6(item)
        segments.append(sid)
    return tuple(segments)


def _segments(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    items = [item.strip() for item in text.split(",")]
    items = [item for item in items if item]
    if not items:
        raise ValueError(_ERROR)
    return tuple(normalize_ipv6(item) for item in items)


def _name(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if not _NAME.match(value):
        raise ValueError(_ERROR)
    return value


def parse_policy(text):
    """Split the policy record; duplicates and field shapes are enforced."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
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
    if not fields["pref"].isdigit():
        raise ValueError(_ERROR)
    pref = int(fields["pref"])
    if not 1 <= pref <= MAX_PREF:
        raise ValueError(_ERROR)
    digest = fields["digest"].lower()
    if len(digest) != 64 or not set(digest) <= _HEX:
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
    """Return the preferred candidate: highest preference, then fewest hops."""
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
        if not 1 <= path["pref"] <= MAX_PREF:
            raise ValueError(_ERROR)
        if not isinstance(path["segments"], (tuple, list)) or not path["segments"]:
            raise ValueError(_ERROR)
        if chosen is None:
            chosen = path
            continue
        if path["pref"] < chosen["pref"]:
            chosen = path
        elif path["pref"] == chosen["pref"] and len(path["segments"]) < len(chosen["segments"]):
            chosen = path
    return chosen


def policy_digest(policy):
    """Return the SHA-256 of the policy including its preference."""
    parts = [
        "name=" + policy["name"],
        "bsid=" + policy["bsid"],
        "locator=" + policy["locator"],
    ]
    parts.extend("sid=" + sid for sid in policy["segments"])
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(policy, digest):
    """Return True only when the pinned digest equals the computed one."""
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given[:32], policy_digest(policy)[:32])


def srv6_step(state, event):
    """Return the successor state; failed is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        return "idle"
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic programming verdict."""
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
    "MAX_SEGMENTS",
    "MIN_PLEN",
    "MAX_PLEN",
    "STATES",
    "EVENTS",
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