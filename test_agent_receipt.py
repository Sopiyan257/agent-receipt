"""Unit tests (offline) + one live testnet integration test."""
import os

import pytest
from stellar_sdk import Keypair

from agent_receipt import (
    Cap,
    Receipt,
    check_cap,
    fund_testnet,
    pay_for_work,
    verify_receipt,
    work_hash,
)

CAPS = [Cap(agent="research-agent", task="*", max_xlm="5.0"),
        Cap(agent="research-agent", task="big-report", max_xlm="20.0")]


def test_work_hash_binds_prompt_and_result():
    assert work_hash("p", "r") == work_hash("p", "r")
    assert work_hash("p", "r") != work_hash("p", "r!")
    assert work_hash("p", "r") != work_hash("p!", "r")
    assert len(work_hash("p", "r")) == 64  # full SHA-256, fits memo-hash


def test_cap_allows_within_budget():
    assert check_cap(CAPS, "research-agent", "any-task", "5.0").max_xlm == "5.0"


def test_cap_exact_task_overrides_wildcard():
    assert check_cap(CAPS, "research-agent", "big-report", "15").max_xlm == "20.0"


def test_cap_blocks_over_budget():
    with pytest.raises(ValueError, match="over budget"):
        check_cap(CAPS, "research-agent", "any-task", "5.0000001")


def test_cap_blocks_unknown_agent_and_bad_amounts():
    with pytest.raises(ValueError, match="no budget cap"):
        check_cap(CAPS, "rogue-agent", "any-task", "1")
    with pytest.raises(ValueError):
        check_cap(CAPS, "research-agent", "any-task", "0")
    with pytest.raises(ValueError):
        check_cap(CAPS, "research-agent", "any-task", "not-a-number")


def test_receipt_roundtrip(tmp_path):
    r = Receipt(task_id="t1", agent="a", prompt="p", result="r",
                work_hash=work_hash("p", "r"), payer="G" + "A" * 55,
                recipient="G" + "B" * 55, amount_xlm="1.5", cap_xlm="5.0",
                tx_hash="ab" * 32, network="testnet", created_at=1)
    assert Receipt.load(r.save(tmp_path)) == r


@pytest.mark.skipif(os.environ.get("AGENT_RECEIPT_LIVE") != "1",
                    reason="set AGENT_RECEIPT_LIVE=1 for the live testnet test")
def test_live_testnet_pay_verify_and_tamper():
    payer, agent = Keypair.random(), Keypair.random()
    fund_testnet(payer.public_key)
    fund_testnet(agent.public_key)
    receipt = pay_for_work(
        payer_secret=payer.secret, recipient=agent.public_key,
        amount_xlm="1.5", prompt="prompt", result="result",
        agent="research-agent", task_id="pytest-live", caps=CAPS,
    )
    assert verify_receipt(receipt).ok
    tampered = Receipt(**{**receipt.__dict__, "result": "result!"})
    verdict = verify_receipt(tampered)
    assert not verdict.ok and not verdict.checks["hash_matches_work"]
