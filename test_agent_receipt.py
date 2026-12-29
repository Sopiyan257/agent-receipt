"""Unit tests (offline) + one live testnet integration test.

Covers the audit findings: delimiter collision, forged/unsigned cap,
replay (duplicate task_id), cumulative daily cap, recipient allowlist.
"""
import copy
import json
import os
import time
from dataclasses import asdict

import pytest
from stellar_sdk import Keypair

from agent_receipt import (
    AgentPolicy,
    Policy,
    Receipt,
    enforce_policy,
    fund_testnet,
    pay_for_work,
    normalize_amount,
    verify_receipt,
    work_hash,
)

OWNER = Keypair.random()
AGENT_WALLET = Keypair.random().public_key
ROGUE_WALLET = Keypair.random().public_key


def make_policy(daily="12.0", per_tx="5.0"):
    return Policy(owner=OWNER.public_key, agents={
        "research-agent": AgentPolicy(
            max_per_tx_xlm=per_tx, daily_cap_xlm=daily,
            allowed_recipients=[AGENT_WALLET],
            task_caps={"big-report": "20.0"})}).sign(OWNER.secret)


def hash_kwargs(**over):
    kw = dict(agent="research-agent", task_id="t1", recipient=AGENT_WALLET,
              amount_xlm="1.5", cap_xlm="5.0", timestamp=1_700_000_000,
              prompt="p", result="r")
    kw.update(over)
    return kw


def make_receipt(policy, tmp_path, task_id="t1", amount="1.5", created_at=None,
                 tx_hash="ab" * 32, result="r", prompt="p"):
    created_at = created_at or int(time.time())
    cap = policy.agents["research-agent"].cap_for(task_id)
    r = Receipt(task_id=task_id, agent="research-agent", prompt=prompt,
                result=result,
                work_hash=work_hash(**hash_kwargs(
                    task_id=task_id, amount_xlm=amount, cap_xlm=cap,
                    timestamp=created_at, prompt=prompt, result=result)),
                payer="G" + "A" * 55, recipient=AGENT_WALLET,
                amount_xlm=amount, cap_xlm=cap, owner=policy.owner,
                policy=asdict(policy), tx_hash=tx_hash, network="testnet",
                created_at=created_at)
    r.save(tmp_path)
    return r


# --------------------------------------------------------------- hashing
def test_work_hash_binds_every_field():
    base = work_hash(**hash_kwargs())
    assert len(base) == 64  # full SHA-256, fits memo-hash
    for field, value in [("result", "r!"), ("prompt", "p!"), ("task_id", "t2"),
                        ("recipient", ROGUE_WALLET), ("amount_xlm", "2.5"),
                        ("cap_xlm", "100.0"), ("timestamp", 1_700_000_001),
                        ("agent", "other-agent")]:
        assert work_hash(**hash_kwargs(**{field: value})) != base, field


def test_no_delimiter_collision():
    # Old scheme SHA256(prompt + "\n---\n" + result) collided for these pairs.
    a = work_hash(**hash_kwargs(prompt="x\n---\ny", result="z"))
    b = work_hash(**hash_kwargs(prompt="x", result="y\n---\nz"))
    assert a != b


# ---------------------------------------------------------------- policy
def test_policy_signature_roundtrip_and_forgery():
    policy = make_policy()
    assert policy.verify_signature()
    forged = Policy.from_dict(json.loads(json.dumps(asdict(policy))))
    forged.agents["research-agent"].max_per_tx_xlm = "100.0"
    assert not forged.verify_signature()
    unsigned = Policy(owner=OWNER.public_key, agents=policy.agents)
    assert not unsigned.verify_signature()


def test_enforce_allows_within_policy(tmp_path):
    cap = enforce_policy(make_policy(), agent="research-agent", task_id="t1",
                         recipient=AGENT_WALLET, amount_xlm="5.0",
                         receipts_dir=tmp_path)
    assert cap == "5"  # normalized
    cap = enforce_policy(make_policy(), agent="research-agent",
                         task_id="big-report", recipient=AGENT_WALLET,
                         amount_xlm="10", receipts_dir=tmp_path)
    assert cap == "20"  # normalized; exact-task cap overrides per-tx cap


def test_enforce_blocks_over_budget_unknown_and_bad_amounts(tmp_path):
    policy = make_policy()
    with pytest.raises(ValueError, match="over budget"):
        enforce_policy(policy, agent="research-agent", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="5.0000001",
                       receipts_dir=tmp_path)
    with pytest.raises(ValueError, match="no policy"):
        enforce_policy(policy, agent="rogue", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="1",
                       receipts_dir=tmp_path)
    with pytest.raises(ValueError):
        enforce_policy(policy, agent="research-agent", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="0",
                       receipts_dir=tmp_path)


def test_enforce_blocks_forged_policy(tmp_path):
    forged = Policy.from_dict(json.loads(json.dumps(asdict(make_policy()))))
    forged.agents["research-agent"].max_per_tx_xlm = "100.0"
    with pytest.raises(ValueError, match="signature invalid"):
        enforce_policy(forged, agent="research-agent", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="50",
                       receipts_dir=tmp_path)


def test_enforce_blocks_non_allowlisted_recipient(tmp_path):
    with pytest.raises(ValueError, match="allowlist"):
        enforce_policy(make_policy(), agent="research-agent", task_id="t1",
                       recipient=ROGUE_WALLET, amount_xlm="1",
                       receipts_dir=tmp_path)


def test_enforce_blocks_replay_duplicate_task_id(tmp_path):
    policy = make_policy()
    make_receipt(policy, tmp_path, task_id="t1")
    with pytest.raises(ValueError, match="duplicate task_id"):
        enforce_policy(policy, agent="research-agent", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="1.5",
                       receipts_dir=tmp_path)


def test_enforce_blocks_cumulative_daily_cap(tmp_path):
    policy = make_policy(daily="12.0")
    make_receipt(policy, tmp_path, task_id="t1", amount="5.0", tx_hash="aa" * 32)
    make_receipt(policy, tmp_path, task_id="t2", amount="5.0", tx_hash="bb" * 32)
    # 10 already spent today; another 5 fits per-tx but breaks the daily cap.
    with pytest.raises(ValueError, match="cumulative daily cap"):
        enforce_policy(policy, agent="research-agent", task_id="t3",
                       recipient=AGENT_WALLET, amount_xlm="5.0",
                       receipts_dir=tmp_path)
    # ...while 2.0 still fits exactly.
    assert enforce_policy(policy, agent="research-agent", task_id="t3",
                          recipient=AGENT_WALLET, amount_xlm="2.0",
                          receipts_dir=tmp_path) == "5"


# -------------------------------------------------------------- verifier
def test_verify_offline_happy_path(tmp_path):
    policy = make_policy()
    r = make_receipt(policy, tmp_path)
    v = verify_receipt(r, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert v.ok, v.detail


def test_verify_rejects_tampered_result(tmp_path):
    policy = make_policy()
    r = make_receipt(policy, tmp_path)
    tampered = Receipt(**{**asdict(r), "result": "r!"})
    v = verify_receipt(tampered, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok and not v.checks["hash_matches_work"]


def test_verify_rejects_forged_cap(tmp_path):
    policy = make_policy()
    r = make_receipt(policy, tmp_path)
    forged_policy = copy.deepcopy(r.policy)
    forged_policy["agents"]["research-agent"]["max_per_tx_xlm"] = "100.0"
    forged = Receipt(**{**asdict(r), "policy": forged_policy, "cap_xlm": "100.0"})
    v = verify_receipt(forged, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok and not v.checks["policy_signature_valid"]


def test_verify_rejects_swapped_owner_when_pinned(tmp_path):
    # Attacker signs their own policy with their own key and swaps owner too.
    attacker = Keypair.random()
    evil = Policy(owner=attacker.public_key, agents={
        "research-agent": AgentPolicy(max_per_tx_xlm="100.0",
                                      daily_cap_xlm="1000.0",
                                      allowed_recipients=[AGENT_WALLET])
    }).sign(attacker.secret)
    r = make_receipt(evil, tmp_path, amount="50.0")
    v = verify_receipt(r, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok and not v.checks["policy_signature_valid"]


def test_verify_rejects_replay_and_cumulative_breach(tmp_path):
    policy = make_policy(daily="6.0")
    first = make_receipt(policy, tmp_path, task_id="t1", amount="5.0",
                         tx_hash="aa" * 32)
    replay = make_receipt(policy, tmp_path, task_id="t1", amount="5.0",
                          tx_hash="bb" * 32)
    # Same task_id, different tx: the second receipt file overwrote the
    # first (same filename), so write the first back under its own name.
    (tmp_path / "t1-first.json").write_text(json.dumps(asdict(first)))
    v = verify_receipt(replay, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok
    assert not v.checks["task_id_unique"]
    assert not v.checks["within_daily_cap"]  # 5 + 5 > 6 daily


def test_receipt_roundtrip(tmp_path):
    r = make_receipt(make_policy(), tmp_path)
    assert Receipt.load(tmp_path / "t1.json") == r


# ------------------------------------------------------------------ live
@pytest.mark.skipif(os.environ.get("AGENT_RECEIPT_LIVE") != "1",
                    reason="set AGENT_RECEIPT_LIVE=1 for the live testnet test")
def test_live_testnet_pay_verify_and_attacks(tmp_path):
    payer, agent = Keypair.random(), Keypair.random()
    fund_testnet(payer.public_key)
    fund_testnet(agent.public_key)
    policy = Policy(owner=OWNER.public_key, agents={
        "research-agent": AgentPolicy(
            max_per_tx_xlm="5.0", daily_cap_xlm="12.0",
            allowed_recipients=[agent.public_key])}).sign(OWNER.secret)
    receipt = pay_for_work(
        payer_secret=payer.secret, recipient=agent.public_key,
        amount_xlm="1.5", prompt="prompt", result="result",
        agent="research-agent", task_id="pytest-live", policy=policy,
        receipts_dir=tmp_path)
    receipt.save(tmp_path)
    assert verify_receipt(receipt, expected_owner=OWNER.public_key,
                          receipts_dir=tmp_path).ok
    tampered = Receipt(**{**asdict(receipt), "result": "result!"})
    verdict = verify_receipt(tampered, expected_owner=OWNER.public_key,
                             receipts_dir=tmp_path)
    assert not verdict.ok and not verdict.checks["hash_matches_work"]
    with pytest.raises(ValueError, match="duplicate task_id"):
        pay_for_work(payer_secret=payer.secret, recipient=agent.public_key,
                     amount_xlm="1.5", prompt="prompt", result="result",
                     agent="research-agent", task_id="pytest-live",
                     policy=policy, receipts_dir=tmp_path)


def test_unicode_hash_matches_js_verifier():
    # Vector computed with the exact canonical() from docs/index.html under
    # Node (JSON.stringify + TextEncoder UTF-8): identical bytes and hash.
    # Guards the ensure_ascii trap: Python must emit raw UTF-8, not \uXXXX.
    h = work_hash(**hash_kwargs(
        task_id="t-ü", recipient="G" + "A" * 55,
        amount_xlm="1.50", cap_xlm="5.0",
        prompt="Résumé “café” ☕ — naïve", result="Done ✅ pedas 🌶️ gurih"))
    assert h == "9fc7bd8372ecaa9190a9c75c81746c1da3b2657e42e4d82e29d5cffdbfcb2ad0"


def test_amount_normalization_same_hash():
    assert normalize_amount("1.50") == normalize_amount("1.5") == "1.5"
    assert normalize_amount("5.0") == "5"
    assert normalize_amount("0.1000000") == "0.1"
    assert work_hash(**hash_kwargs(amount_xlm="1.50", cap_xlm="5.00")) == \
        work_hash(**hash_kwargs(amount_xlm="1.5", cap_xlm="5"))


def test_expired_policy_rejected(tmp_path):
    policy = Policy(owner=OWNER.public_key, policy_id="p-old",
                    valid_until=int(time.time()) - 60, agents={
        "research-agent": AgentPolicy(max_per_tx_xlm="5.0", daily_cap_xlm="12.0",
                                      allowed_recipients=[AGENT_WALLET])
    }).sign(OWNER.secret)
    with pytest.raises(ValueError, match="expired"):
        enforce_policy(policy, agent="research-agent", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="1.5",
                       receipts_dir=tmp_path)
    # Receipt created after valid_until also fails verification.
    r = make_receipt(policy, tmp_path)
    v = verify_receipt(r, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok and not v.checks["policy_not_expired"]


def test_horizon_requires_successful_native_payment(tmp_path, monkeypatch):
    import agent_receipt
    policy = make_policy()
    r = make_receipt(policy, tmp_path)
    import base64 as b64
    memo = b64.b64encode(bytes.fromhex(r.work_hash)).decode()

    class FakeCall:
        def __init__(self, value): self.value = value
        def call(self): return self.value
    class FakeServer:
        def __init__(self, successful, asset_type):
            self.successful, self.asset_type = successful, asset_type
        def transactions(self):
            outer = self
            class T:
                def transaction(self, h):
                    from datetime import datetime, timezone
                    return FakeCall({"successful": outer.successful,
                                     "source_account": r.payer,
                                     "created_at": datetime.fromtimestamp(
                                         r.created_at, timezone.utc).strftime(
                                         "%Y-%m-%dT%H:%M:%SZ"),
                                     "memo_type": "hash", "memo": memo})
            return T()
        def operations(self):
            outer = self
            class O:
                def for_transaction(self, h):
                    return FakeCall({"_embedded": {"records": [{
                        "type": "payment", "from": r.payer, "to": r.recipient,
                        "amount": "1.5000000", "asset_type": outer.asset_type}]}})
            return O()
    for successful, asset, ok in [(True, "native", True),
                                  (False, "native", False),   # failed tx
                                  (True, "credit_alphanum4", False)]:  # fake XLM
        monkeypatch.setattr(agent_receipt, "_server",
                            lambda url, s=successful, a=asset: FakeServer(s, a))
        v = verify_receipt(r, expected_owner=OWNER.public_key,
                           receipts_dir=tmp_path, check_chain=True)
        assert v.ok is ok, (successful, asset, v.detail)
        assert v.checks["tx_successful"] is successful


# ------------------------------------------------- audit hardening (29 Dec)
def test_receipt_save_rejects_path_traversal(tmp_path):
    policy = make_policy()
    r = make_receipt(policy, tmp_path)
    for bad in ["../evil", "a/b", "..", "", "t1.json", "t 1"]:
        evil = Receipt(**{**asdict(r), "task_id": bad})
        with pytest.raises(ValueError, match="task_id"):
            evil.save(tmp_path)
    assert not (tmp_path.parent / "evil.json").exists()


def test_empty_allowlist_is_fail_closed(tmp_path):
    policy = Policy(owner=OWNER.public_key, agents={
        "research-agent": AgentPolicy(max_per_tx_xlm="5.0",
                                      daily_cap_xlm="12.0",
                                      allowed_recipients=[])
    }).sign(OWNER.secret)
    with pytest.raises(ValueError, match="allowlist"):
        enforce_policy(policy, agent="research-agent", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="1",
                       receipts_dir=tmp_path)
    r = make_receipt(policy, tmp_path)
    v = verify_receipt(r, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok and not v.checks["recipient_allowlisted"]


def test_policy_rejects_bad_caps():
    for bad in ["0", "-1", "NaN", "Infinity", "-Infinity", "1.00000001"]:
        with pytest.raises(ValueError):
            AgentPolicy(max_per_tx_xlm=bad, daily_cap_xlm="12.0",
                        allowed_recipients=[AGENT_WALLET])
        with pytest.raises(ValueError):
            AgentPolicy(max_per_tx_xlm="5.0", daily_cap_xlm="12.0",
                        allowed_recipients=[AGENT_WALLET],
                        task_caps={"t": bad})
    with pytest.raises(ValueError):
        normalize_amount("0.00000001")  # beyond Stellar 7dp
    assert normalize_amount("0.0000001") == "0.0000001"


def test_verify_warns_when_owner_not_pinned(tmp_path):
    r = make_receipt(make_policy(), tmp_path)
    v = verify_receipt(r, receipts_dir=tmp_path, check_chain=False)
    assert v.checks["owner_pinned"] is False
    assert "NOT pinned" in v.detail
    v2 = verify_receipt(r, expected_owner=OWNER.public_key,
                        receipts_dir=tmp_path, check_chain=False)
    assert v2.checks["owner_pinned"] is True and v2.ok


def test_verify_skips_history_checks_without_receipts_dir(tmp_path):
    r = make_receipt(make_policy(), tmp_path)
    v = verify_receipt(r, expected_owner=OWNER.public_key,
                       receipts_dir=None, check_chain=False)
    assert v.checks["task_id_unique"] is None
    assert v.checks["within_daily_cap"] is None
    assert "NOT checked" in v.detail


def test_verify_rejects_wrong_versions(tmp_path):
    r = make_receipt(make_policy(), tmp_path)
    bad_receipt = Receipt(**{**asdict(r), "version": 99})
    v = verify_receipt(bad_receipt, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok and not v.checks["receipt_version_supported"]
    bad_policy = copy.deepcopy(r.policy); bad_policy["version"] = 99
    v = verify_receipt(Receipt(**{**asdict(r), "policy": bad_policy}),
                       expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert not v.ok and not v.checks["policy_version_supported"]


def test_horizon_rejects_extra_payment_and_wrong_source(tmp_path, monkeypatch):
    import agent_receipt
    import base64 as b64
    r = make_receipt(make_policy(), tmp_path)
    memo = b64.b64encode(bytes.fromhex(r.work_hash)).decode()
    good_op = {"type": "payment", "from": r.payer, "to": r.recipient,
               "amount": "1.5000000", "asset_type": "native"}

    class FakeCall:
        def __init__(self, value): self.value = value
        def call(self): return self.value
    class FakeServer:
        def __init__(self, source, ops): self.source, self.ops = source, ops
        def transactions(self):
            outer = self
            class T:
                def transaction(self, h):
                    from datetime import datetime, timezone
                    return FakeCall({"successful": True,
                                     "source_account": outer.source,
                                     "created_at": datetime.fromtimestamp(
                                         r.created_at, timezone.utc).strftime(
                                         "%Y-%m-%dT%H:%M:%SZ"),
                                     "memo_type": "hash", "memo": memo})
            return T()
        def operations(self):
            outer = self
            class O:
                def for_transaction(self, h):
                    return FakeCall({"_embedded": {"records": outer.ops}})
            return O()
    cases = [(r.payer, [good_op], True),
             (r.payer, [good_op, dict(good_op, amount="9")], False),
             (ROGUE_WALLET, [good_op], False)]
    for source, ops, ok in cases:
        monkeypatch.setattr(agent_receipt, "_server",
                            lambda url, s=source, o=ops: FakeServer(s, o))
        v = verify_receipt(r, expected_owner=OWNER.public_key,
                           receipts_dir=tmp_path, check_chain=True)
        assert v.ok is ok, (source, ops, v.detail)
        assert v.checks["payment_matches"] is ok


# ------------------------------------------------ deep audit round 2
def _fake_horizon(monkeypatch, r, *, ledger_ts, ops=None, source=None):
    import agent_receipt
    import base64 as b64
    from datetime import datetime, timezone
    memo = b64.b64encode(bytes.fromhex(r.work_hash)).decode()
    if ops is None:
        ops = [{"type": "payment", "from": r.payer, "to": r.recipient,
                "amount": "1.5000000", "asset_type": "native"}]

    class FakeCall:
        def __init__(self, value): self.value = value
        def call(self): return self.value
    class FakeServer:
        def transactions(self):
            class T:
                def transaction(self, h):
                    return FakeCall({
                        "successful": True,
                        "source_account": source or r.payer,
                        "created_at": datetime.fromtimestamp(
                            ledger_ts, timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"),
                        "memo_type": "hash", "memo": memo})
            return T()
        def operations(self):
            class O:
                def for_transaction(self, h):
                    return FakeCall({"_embedded": {"records": ops}})
            return O()
    monkeypatch.setattr(agent_receipt, "_server", lambda url: FakeServer())


def test_verify_rejects_backdated_created_at(tmp_path, monkeypatch):
    # Receipt claims payment before expiry; ledger says it landed after.
    expiry = int(time.time()) - 3600
    policy = Policy(owner=OWNER.public_key, policy_id="p-exp",
                    valid_until=expiry, agents={
        "research-agent": AgentPolicy(max_per_tx_xlm="5.0",
                                      daily_cap_xlm="12.0",
                                      allowed_recipients=[AGENT_WALLET])
    }).sign(OWNER.secret)
    r = make_receipt(policy, tmp_path, created_at=expiry - 60)
    _fake_horizon(monkeypatch, r, ledger_ts=expiry + 3600)
    v = verify_receipt(r, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=True)
    assert not v.ok
    assert v.checks["timestamp_matches_ledger"] is False
    assert v.checks["policy_not_expired"] is False  # ledger time governs
    # Within tolerance of ledger time: passes.
    r2 = make_receipt(make_policy(), tmp_path, task_id="t2")
    _fake_horizon(monkeypatch, r2, ledger_ts=r2.created_at + 120)
    v2 = verify_receipt(r2, expected_owner=OWNER.public_key,
                        receipts_dir=tmp_path, check_chain=True)
    assert v2.ok and v2.checks["timestamp_matches_ledger"] is True


def test_verify_invalid_amount_fails_not_crashes(tmp_path):
    r = make_receipt(make_policy(), tmp_path)
    for bad in ["NaN", "-1", "0", "Infinity", "garbage", "1e999999"]:
        v = verify_receipt(Receipt(**{**asdict(r), "amount_xlm": bad}),
                           expected_owner=OWNER.public_key,
                           receipts_dir=tmp_path, check_chain=False)
        assert not v.ok and v.checks["within_signed_cap"] is False, bad
    with pytest.raises(ValueError):
        normalize_amount("1e999999")


def test_enforce_rejects_wrong_policy_version(tmp_path):
    policy = make_policy()
    policy.version = 99
    policy.sign(OWNER.secret)  # valid signature, wrong version
    with pytest.raises(ValueError, match="policy version"):
        enforce_policy(policy, agent="research-agent", task_id="t1",
                       recipient=AGENT_WALLET, amount_xlm="1",
                       receipts_dir=tmp_path)


def test_verify_rejects_smuggled_non_payment_op(tmp_path, monkeypatch):
    r = make_receipt(make_policy(), tmp_path)
    good = {"type": "payment", "from": r.payer, "to": r.recipient,
            "amount": "1.5000000", "asset_type": "native"}
    for extra in [{"type": "path_payment_strict_send"},
                  {"type": "account_merge", "account": r.payer}]:
        _fake_horizon(monkeypatch, r, ledger_ts=r.created_at,
                      ops=[good, extra])
        v = verify_receipt(r, expected_owner=OWNER.public_key,
                           receipts_dir=tmp_path, check_chain=True)
        assert not v.ok and v.checks["payment_matches"] is False, extra


def test_verify_network_and_expiry_warnings(tmp_path):
    r = make_receipt(make_policy(), tmp_path)  # valid_until=0 policy
    v = verify_receipt(r, expected_owner=OWNER.public_key,
                       receipts_dir=tmp_path, check_chain=False)
    assert v.checks["network_matches"] is True
    assert v.checks["policy_expiry_set"] is False
    assert "no expiry" in v.detail and v.ok  # warning, not failure
    assert v.checks["timestamp_matches_ledger"] is None  # SKIP offline
    bad = Receipt(**{**asdict(r), "network": "public"})
    v2 = verify_receipt(bad, expected_owner=OWNER.public_key,
                        receipts_dir=tmp_path, check_chain=False)
    assert not v2.ok and v2.checks["network_matches"] is False


def test_scan_warns_on_corrupt_and_spent_filters_owner(tmp_path, capsys):
    import agent_receipt
    policy = make_policy()
    make_receipt(policy, tmp_path, task_id="t1", amount="5.0",
                 tx_hash="aa" * 32)
    (tmp_path / "corrupt.json").write_text("{not json")
    receipts = agent_receipt._scan_receipts(tmp_path)
    assert len(receipts) == 1
    assert "corrupt.json" in capsys.readouterr().err
    day = agent_receipt._utc_day(receipts[0].created_at)
    assert agent_receipt.spent_on_day(
        receipts, "research-agent", day, owner=policy.owner) == 5
    assert agent_receipt.spent_on_day(
        receipts, "research-agent", day, owner=ROGUE_WALLET) == 0
