"""Public smoke tests for SRv6 policy programming."""

from __future__ import annotations

import hashlib

import pytest

from srv6 import (
    best_path,
    evaluate,
    normalize_ipv6,
    parse_locator,
    parse_policy,
    parse_seglist,
    policy_digest,
    srv6_step,
    verify_digest,
)

LOCATOR = "2001:db8:1::/48"
BSID = "2001:db8:1:ff::1"
SIDS = ("2001:db8:1:1::1", "2001:db8:1:2::1")
CTX = {"state": "idle", "event": "program"}


def digest_for(name="p100", bsid=BSID, locator=LOCATOR, pref=100, segments=SIDS):
    parts = ["name=" + name, "bsid=" + bsid, "locator=" + locator, "pref=" + str(pref)]
    parts.extend("sid=" + sid for sid in segments)
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def policy(name="p100", bsid=BSID, locator=LOCATOR, segments=SIDS, pref=100,
           digest=None, tail=""):
    body = "; ".join([
        "name=" + name,
        "bsid=" + bsid,
        "locator=" + locator,
        "seglist=" + ",".join(segments),
        "pref=" + str(pref),
    ])
    if digest is None:
        digest = digest_for(name, bsid, locator, pref, segments)
    return body + "; digest=" + digest + tail


def test_record_and_address_surface() -> None:
    record = parse_policy(policy())
    assert (record["pref"], record["name"]) == (100, "p100")
    assert record["fields"] == ("bsid", "digest", "locator", "name", "pref", "seglist")
    assert normalize_ipv6("2001:0DB8::1") == "2001:db8::1"
    assert normalize_ipv6("2001:db8:0:0:0:0:0:1") == "2001:db8::1"
    for bad in ("2001:db8::1/128", "10.0.0.1", "2001:db8::zz", "2001:db8::1%eth0", ""):
        with pytest.raises(ValueError):
            normalize_ipv6(bad)
    with pytest.raises(ValueError):
        parse_policy(policy() + "; pref=200")
    with pytest.raises(ValueError):
        parse_policy(policy(pref=0))
    with pytest.raises(ValueError):
        parse_policy(policy(digest="0" * 63))
    with pytest.raises(ValueError):
        parse_policy(policy() + "; extra=1")


def test_locator_prefix_bounds_and_canonical_host_bits() -> None:
    assert parse_locator("2001:db8:1::/48") == "2001:db8:1::/48"
    assert parse_locator("2001:db8:1:0::/64") == "2001:db8:1::/64"
    assert parse_locator("2001:db8::/32") == "2001:db8::/32"
    for bad in ("2001:db8::/16", "2001:db8:1::/65", "2001:db8:1:1::/48",
                "10.0.0.0/8", "2001:db8:1::", "2001:db8:1::/48%eth0"):
        with pytest.raises(ValueError):
            parse_locator(bad)


def test_segment_list_constraints() -> None:
    ten = tuple("2001:db8:1:%x::1" % index for index in range(1, 11))
    eleven = ten + ("2001:db8:1:b::1",)
    assert len(parse_seglist(",".join(ten), LOCATOR)) == 10
    with pytest.raises(ValueError):
        parse_seglist(",".join(eleven), LOCATOR)
    with pytest.raises(ValueError):
        parse_seglist("2001:db8:1:1::1,2001:db8:1:1::1", LOCATOR)
    with pytest.raises(ValueError):
        parse_seglist("2001:db8:9::1", LOCATOR)
    assert parse_seglist("2001:db8:1:1::1,2001:db8:1:2::1,2001:db8:1:1::1", LOCATOR) == (
        "2001:db8:1:1::1", "2001:db8:1:2::1", "2001:db8:1:1::1")


def test_path_preference_and_digest() -> None:
    low = {"pref": 100, "segments": SIDS}
    high = {"pref": 200, "segments": SIDS}
    short = {"pref": 200, "segments": (SIDS[0],)}
    assert best_path((low, high)) is high
    assert best_path((high, low)) is high
    assert best_path((high, short)) is short
    with pytest.raises(ValueError):
        best_path(())
    record = parse_policy(policy())
    other = parse_policy(policy(pref=200))
    assert policy_digest(record) != policy_digest(other)
    expected = policy_digest(record)
    assert verify_digest(record, expected) is True
    assert verify_digest(record, expected[:32] + "f" * 32) is False
    assert verify_digest(record, expected[:63]) is False
    with pytest.raises(ValueError):
        verify_digest(record, "")


def test_state_machine_and_pipeline() -> None:
    assert srv6_step("idle", "program") == "programmed"
    assert srv6_step("programmed", "withdraw") == "withdrawn"
    assert srv6_step("programmed", "fail") == "failed"
    assert srv6_step("withdrawn", "reset") == "idle"
    with pytest.raises(ValueError):
        srv6_step("failed", "reset")
    with pytest.raises(ValueError):
        srv6_step("idle", "withdraw")
    out = evaluate(policy(), dict(CTX, digest=digest_for()))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "name": "p100",
        "bsid": BSID,
        "locator": LOCATOR,
        "segments": SIDS,
        "digest_ok": True,
        "state": "programmed",
    }