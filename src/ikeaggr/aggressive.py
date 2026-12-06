"""IKEv1 aggressive mode: decode, proposal selection, identity, hash, decision."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid ike message"
STAGES = ("decode", "proposal", "identity", "verify", "decide")
ENCR = ("3des", "aes")
HASHES = ("sha1", "sha256")
AUTH = ("psk",)
GROUPS = (2, 14)
ID_TYPES = ("ipv4", "fqdn", "ufqdn", "keyid")
MAX_PROPOSALS = 8
MESSAGE_KEYS = ("version", "exchange", "flags", "cookie_i", "cookie_r", "message_id", "payload")
PAYLOAD_KEYS = ("sa", "ke", "nonce", "id", "hash")
PROPOSAL_KEYS = ("number", "protocol", "encr", "hash", "auth", "group", "lifetime")
POLICY_PROPOSAL_KEYS = ("encr", "hash", "auth", "group", "max_lifetime")
POLICY_KEYS = ("proposals", "psk", "peer_id")
COOKIE = re.compile(r"^[0-9a-f]{16}$")
KE = re.compile(r"^(?:[0-9a-f]{2}){32,128}$")
NONCE = re.compile(r"^(?:[0-9a-f]{2}){8,32}$")
HASH64 = re.compile(r"^[0-9a-f]{64}$")
FQDN = re.compile(r"^[a-z0-9.-]{1,255}$")
MAILBOX = re.compile(r"^[\x21-\x7e]{3,255}$")
KEYID = re.compile(r"^[\x21-\x7e]{1,128}$")
PLAIN64 = re.compile(r"^[\x20-\x7e]{8,64}$")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _text(value, pattern):
    if not isinstance(value, str) or pattern.match(value) is None:
        _fail()
    return value


def _ipv4(value):
    text = _text(value, re.compile(r"^[\x20-\x7e]{7,15}$"))
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    for part in parts:
        if not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        if not 0 <= int(part) <= 255:
            _fail()
    return ".".join(str(int(part)) for part in parts)


def profile():
    """Report the aggressive mode vocabulary and negotiation budgets."""
    return {
        "stages": list(STAGES),
        "version": 4,
        "exchange": 4,
        "encr": list(ENCR),
        "hash": list(HASHES),
        "auth": list(AUTH),
        "groups": list(GROUPS),
        "id_types": list(ID_TYPES),
        "max_proposals": MAX_PROPOSALS,
    }


def _proposal(raw):
    _mapping(raw, PROPOSAL_KEYS)
    number = _int(raw["number"], 1, 255)
    _int(raw["protocol"], 1, 1)
    if raw["encr"] not in ENCR:
        _fail()
    if raw["hash"] not in HASHES:
        _fail()
    if raw["auth"] not in AUTH:
        _fail()
    if raw["group"] not in GROUPS:
        _fail()
    lifetime = _int(raw["lifetime"], 60, 86400)
    return {
        "number": number,
        "protocol": 1,
        "encr": raw["encr"],
        "hash": raw["hash"],
        "auth": raw["auth"],
        "group": raw["group"],
        "lifetime": lifetime,
    }


def _identity(raw):
    _mapping(raw, ("type", "value"))
    kind = raw["type"]
    if kind not in ID_TYPES:
        _fail()
    if kind == "ipv4":
        value = _ipv4(raw["value"])
    elif kind == "fqdn":
        value = _text(raw["value"], FQDN)
    elif kind == "ufqdn":
        value = _text(raw["value"], MAILBOX)
        if "@" not in value:
            _fail()
    else:
        value = _text(raw["value"], KEYID)
    return {"type": kind, "value": value}


def decode_message(message):
    """Validate the aggressive mode message and normalize its payload."""
    _mapping(message, MESSAGE_KEYS)
    _int(message["version"], 4, 4)
    _int(message["exchange"], 4, 4)
    flags = _int(message["flags"], 0, 7)
    cookie_i = _text(message["cookie_i"], COOKIE)
    cookie_r = _text(message["cookie_r"], COOKIE)
    _int(message["message_id"], 0, 0)
    payload = _mapping(message["payload"], PAYLOAD_KEYS)
    proposals = [_proposal(item) for item in _items(payload["sa"], 1, MAX_PROPOSALS)]
    numbers = [item["number"] for item in proposals]
    if len(set(numbers)) != len(numbers):
        _fail()
    ke = _text(payload["ke"], KE)
    nonce = _text(payload["nonce"], NONCE)
    identity = _identity(payload["id"])
    digest = _text(payload["hash"], HASH64)
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": [STAGES[0]],
        "message": {
            "flags": flags,
            "cookie_i": cookie_i,
            "cookie_r": cookie_r,
            "proposals": proposals,
            "ke": ke,
            "nonce": nonce,
            "id": identity,
            "hash": digest,
        },
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "selected": None,
        "audit": [],
    }


def _policy(policy):
    _mapping(policy, POLICY_KEYS)
    psk = _text(policy["psk"], PLAIN64)
    peer = policy["peer_id"]
    if peer is not None and not isinstance(peer, str):
        _fail()
    proposals = _items(policy["proposals"], 1, MAX_PROPOSALS)
    checked = []
    for item in proposals:
        _mapping(item, POLICY_PROPOSAL_KEYS)
        if item["encr"] not in ENCR or item["hash"] not in HASHES:
            _fail()
        if item["auth"] not in AUTH or item["group"] not in GROUPS:
            _fail()
        checked.append(
            {
                "encr": item["encr"],
                "hash": item["hash"],
                "auth": item["auth"],
                "group": item["group"],
                "max_lifetime": _int(item["max_lifetime"], 60, 86400),
            }
        )
    return {"psk": psk, "peer_id": peer, "proposals": checked}


def select_proposal(decoded, policy):
    """Walk the policy in order and take the first acceptable offered proposal."""
    if decoded.get("state") != "decoded":
        return decoded
    checked = _policy(policy)
    offered = sorted(decoded["message"]["proposals"], key=lambda item: item["number"])
    chosen = None
    for index, wanted in enumerate(checked["proposals"]):
        for proposal in offered:
            if (
                proposal["encr"] == wanted["encr"]
                and proposal["hash"] == wanted["hash"]
                and proposal["auth"] == wanted["auth"]
                and proposal["group"] == wanted["group"]
                and proposal["lifetime"] <= wanted["max_lifetime"]
            ):
                chosen = {"proposal": proposal, "policy_index": index}
                break
        if chosen is not None:
            break
    if chosen is None:
        return _rejected("proposal", "no_proposal")
    return {
        "state": "negotiated",
        "stage": "proposal",
        "stages": list(STAGES[:2]),
        "message": decoded["message"],
        "policy": checked,
        "selected": chosen["proposal"],
        "policy_index": chosen["policy_index"],
    }


def check_identity(negotiated):
    """Compare the peer identity carried in the message with the policy."""
    if negotiated.get("state") != "negotiated":
        return negotiated
    peer = negotiated["policy"]["peer_id"]
    if peer is not None and negotiated["message"]["id"]["value"] != peer:
        return _rejected("identity", "peer_mismatch")
    state = dict(negotiated)
    state["state"] = "identified"
    state["stage"] = "identity"
    state["stages"] = list(STAGES[:3])
    return state


def _expected(cert):
    text = "|".join(
        [
            cert["psk"],
            cert["cookie_i"],
            cert["cookie_r"],
            cert["nonce_i"],
            cert["nonce_r"],
            cert["id_value"],
        ]
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_hash(identified, nonce_r):
    """Verify the responder hash over both nonces and the peer identity."""
    if identified.get("state") != "identified":
        return identified
    other = _text(nonce_r, NONCE)
    message = identified["message"]
    expected = _expected(
        {
            "psk": identified["policy"]["psk"],
            "cookie_i": message["cookie_i"],
            "cookie_r": message["cookie_r"],
            "nonce_i": message["nonce"],
            "nonce_r": other,
            "id_value": message["id"]["value"],
        }
    )
    if len(message["hash"]) != 64 or message["hash"] != expected:
        return _rejected("verify", "bad_hash")
    state = dict(identified)
    state["state"] = "verified"
    state["stage"] = "verify"
    state["stages"] = list(STAGES[:4])
    state["nonce_r"] = other
    return state


def decide(verified):
    """Emit the negotiation result and the audit record."""
    if verified.get("state") != "verified":
        return verified
    message = verified["message"]
    return {
        "state": "accepted",
        "stage": "decide",
        "stages": list(STAGES),
        "selected": verified["selected"],
        "policy_index": verified["policy_index"],
        "peer": message["id"]["value"],
        "audit": [
            {
                "cookie_i": message["cookie_i"],
                "peer": message["id"]["value"],
                "policy_index": verified["policy_index"],
                "proposal": verified["selected"]["number"],
            }
        ],
    }


def run_handshake(message, policy, nonce_r="b" * 32):
    """Drive decode, proposal, identity, verify and decide with rollback."""
    try:
        decoded = decode_message(message)
    except (ValueError, TypeError, KeyError):
        return _rejected("decode", "malformed_message")
    try:
        negotiated = select_proposal(decoded, policy)
    except (ValueError, TypeError, KeyError):
        return _rejected("proposal", "malformed_policy")
    if negotiated["state"] != "negotiated":
        return negotiated
    identified = check_identity(negotiated)
    if identified["state"] != "identified":
        return identified
    try:
        verified = verify_hash(identified, nonce_r)
    except (ValueError, TypeError, KeyError):
        return _rejected("verify", "malformed_nonce")
    if verified["state"] != "verified":
        return verified
    return decide(verified)