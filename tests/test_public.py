"""Public acceptance tests for the IKEv1 aggressive mode exercise."""

from __future__ import annotations

import hashlib

import pytest

from ikeaggr import (
    STAGES,
    check_identity,
    decode_message,
    decide,
    profile,
    run_handshake,
    select_proposal,
    verify_hash,
)

COOKIE_I = "1" * 16
COOKIE_R = "2" * 16
NONCE_I = "a" * 32
NONCE_R = "b" * 32
PSK = "s3cret-psk"
PEER = "vpn.example.com"
POLICY = {
    "proposals": [
        {"encr": "aes", "hash": "sha256", "auth": "psk", "group": 14, "max_lifetime": 28800}
    ],
    "psk": PSK,
    "peer_id": PEER,
}


def hash_value(nonce_r=NONCE_R, peer=PEER, psk=PSK):
    text = "|".join([psk, COOKIE_I, COOKIE_R, NONCE_I, nonce_r, peer])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def proposal(number=1, encr="aes", digest="sha256", group=14, lifetime=28800):
    return {
        "number": number,
        "protocol": 1,
        "encr": encr,
        "hash": digest,
        "auth": "psk",
        "group": group,
        "lifetime": lifetime,
    }


def message(
    proposals=None,
    ident=None,
    digest=None,
    version=4,
    exchange=4,
    message_id=0,
    nonce=NONCE_I,
    flags=0,
):
    payload = {
        "sa": [proposal()] if proposals is None else proposals,
        "ke": "c" * 64,
        "nonce": nonce,
        "id": {"type": "fqdn", "value": PEER} if ident is None else ident,
        "hash": hash_value() if digest is None else digest,
    }
    return {
        "version": version,
        "exchange": exchange,
        "flags": flags,
        "cookie_i": COOKIE_I,
        "cookie_r": COOKIE_R,
        "message_id": message_id,
        "payload": payload,
    }


def test_vocabulary_and_message_version():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["version"] == 4 and front["exchange"] == 4
    assert front["groups"] == [2, 14]
    assert decode_message(message())["state"] == "decoded"

    with pytest.raises(ValueError):
        decode_message(message(version=5))
    with pytest.raises(ValueError):
        decode_message(message(version=1))


def test_cookie_and_nonce_lengths():
    with pytest.raises(ValueError):
        decode_message(message() | {"cookie_i": "1" * 14})
    with pytest.raises(ValueError):
        decode_message(message() | {"cookie_r": "2" * 17})
    with pytest.raises(ValueError):
        decode_message(message(nonce="a" * 15))
    assert decode_message(message(nonce="a" * 16))["state"] == "decoded"


def test_exchange_must_be_aggressive():
    with pytest.raises(ValueError):
        decode_message(message(exchange=2))
    with pytest.raises(ValueError):
        decode_message(message(message_id=1))


def test_proposal_group_and_transform_sets():
    with pytest.raises(ValueError):
        decode_message(message(proposals=[proposal(group=5)]))
    with pytest.raises(ValueError):
        decode_message(message(proposals=[proposal(encr="des")]))
    with pytest.raises(ValueError):
        decode_message(message(proposals=[proposal(digest="md5")]))
    assert decode_message(message(proposals=[proposal(group=2)]))["state"] == "decoded"


def test_responder_hash_covers_both_nonces():
    stale = hash_value(nonce_r=NONCE_R)
    out = run_handshake(message(digest=stale), POLICY, nonce_r="c" * 32)
    assert out["state"] == "rejected" and out["stage"] == "verify"
    assert out["reason"] == "bad_hash" and out["stages"] == list(STAGES[:4])
    assert out["audit"] == []

    good = run_handshake(message(), POLICY, nonce_r=NONCE_R)
    assert good["state"] == "accepted" and good["stages"] == list(STAGES)
    assert good["audit"] == [
        {"cookie_i": COOKIE_I, "peer": PEER, "policy_index": 0, "proposal": 1}
    ]