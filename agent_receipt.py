#!/usr/bin/env python3
"""AgentReceipt: budget-capped agent payments on Stellar, bound to the work.

An owner sets a budget cap per agent/task. When an agent finishes a task,
the prompt+result are SHA-256 hashed and the payment is sent on Stellar
with that hash as the transaction's memo-hash (Stellar memo-hash is exactly
32 bytes, so the full SHA-256 fits). Anyone can later pull the transaction
from Horizon and verify: hash matches the work, amount and recipient match
the receipt, and the amount is within the owner's cap. Change one byte of
the result and verification fails.

Testnet only by default. Secrets come from the environment, never the repo.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.request
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path

from stellar_sdk import Asset, HashMemo, Keypair, Network, Server, TransactionBuilder

HORIZON_TESTNET = "https://horizon-testnet.stellar.org"
FRIENDBOT = "https://friendbot.stellar.org"
RECEIPTS_DIR = Path(os.environ.get("AGENT_RECEIPT_DIR", "receipts"))


# ---------------------------------------------------------------- hashing
def work_hash(prompt: str, result: str) -> str:
    """SHA-256 hex digest binding a prompt to its result."""
    payload = f"{prompt}\n---\n{result}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


# ------------------------------------------------------------------- caps
@dataclass
class Cap:
    agent: str          # agent identifier (label, e.g. "research-agent")
    task: str           # task identifier or "*" for any task
    max_xlm: str        # decimal string, e.g. "5.0"


def load_caps(path: str | Path) -> list[Cap]:
    data = json.loads(Path(path).read_text())
    return [Cap(**row) for row in data]


def check_cap(caps: list[Cap], agent: str, task: str, amount_xlm: str) -> Cap:
    """Return the matching cap or raise ValueError if over budget / no cap."""
    try:
        amount = Decimal(amount_xlm)
    except InvalidOperation:
        raise ValueError(f"invalid amount: {amount_xlm!r}")
    if amount <= 0:
        raise ValueError("amount must be positive")
    matches = [c for c in caps if c.agent == agent and c.task in (task, "*")]
    if not matches:
        raise ValueError(f"no budget cap defined for agent={agent!r} task={task!r}")
    # Most specific (exact task) cap wins over wildcard.
    cap = next((c for c in matches if c.task == task), matches[0])
    if amount > Decimal(cap.max_xlm):
        raise ValueError(
            f"over budget: {amount} XLM exceeds cap {cap.max_xlm} XLM "
            f"for agent={agent!r} task={task!r}"
        )
    return cap


# ---------------------------------------------------------------- receipt
@dataclass
class Receipt:
    task_id: str
    agent: str
    prompt: str
    result: str
    work_hash: str
    payer: str
    recipient: str
    amount_xlm: str
    cap_xlm: str
    tx_hash: str
    network: str
    created_at: int

    def save(self, directory: Path = RECEIPTS_DIR) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.task_id}.json"
        path.write_text(json.dumps(asdict(self), indent=2) + "\n")
        return path

    @classmethod
    def load(cls, path: str | Path) -> "Receipt":
        return cls(**json.loads(Path(path).read_text()))


# ------------------------------------------------------------------ chain
def _server(horizon_url: str) -> Server:
    server = Server(horizon_url)
    # Fail fast and let our own same-envelope retry handle transient stalls.
    server._client.num_retries = 0
    server._client.post_timeout = 15
    server._client.request_timeout = 15
    return server


def fund_testnet(public_key: str) -> None:
    """Fund a testnet account via Friendbot (testnet XLM has no value)."""
    url = f"{FRIENDBOT}/?addr={public_key}"
    req = urllib.request.Request(url, headers={"User-Agent": "agent-receipt/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()


def pay_for_work(
    payer_secret: str,
    recipient: str,
    amount_xlm: str,
    prompt: str,
    result: str,
    agent: str,
    task_id: str,
    caps: list[Cap],
    horizon_url: str = HORIZON_TESTNET,
) -> Receipt:
    """Check the cap, then pay on Stellar with memo-hash = SHA-256(work)."""
    cap = check_cap(caps, agent, task_id, amount_xlm)
    digest = work_hash(prompt, result)
    payer = Keypair.from_secret(payer_secret)
    server = _server(horizon_url)
    account = server.load_account(payer.public_key)
    tx = (
        TransactionBuilder(
            source_account=account,
            network_passphrase=Network.TESTNET_NETWORK_PASSPHRASE,
            base_fee=100,
        )
        .append_payment_op(destination=recipient, asset=Asset.native(), amount=amount_xlm)
        .add_memo(HashMemo(bytes.fromhex(digest)))
        .set_timeout(60)
        .build()
    )
    tx.sign(payer)
    # Resubmitting the same signed envelope is safe: same sequence number,
    # so Horizon can never apply it twice. Retry transient network timeouts,
    # checking first whether the tx already landed.
    tx_hash = tx.hash_hex()
    response = None
    for attempt in range(4):
        try:
            response = server.submit_transaction(tx)
            break
        except Exception:
            try:
                landed = server.transactions().transaction(tx_hash).call()
                if landed.get("successful"):
                    response = {"hash": tx_hash}
                    break
            except Exception:
                pass
            if attempt == 3:
                raise
            time.sleep(3)
    return Receipt(
        task_id=task_id,
        agent=agent,
        prompt=prompt,
        result=result,
        work_hash=digest,
        payer=payer.public_key,
        recipient=recipient,
        amount_xlm=amount_xlm,
        cap_xlm=cap.max_xlm,
        tx_hash=response["hash"],
        network="testnet",
        created_at=int(time.time()),
    )


@dataclass
class Verification:
    ok: bool
    checks: dict[str, bool]
    detail: str = ""


def verify_receipt(receipt: Receipt, horizon_url: str = HORIZON_TESTNET) -> Verification:
    """Independently verify a receipt against Horizon. No trust in the payer."""
    checks: dict[str, bool] = {}
    # 1. The work still hashes to the claimed digest (tamper detection).
    checks["hash_matches_work"] = work_hash(receipt.prompt, receipt.result) == receipt.work_hash
    # 2. Amount is within the owner's cap recorded in the receipt.
    checks["within_cap"] = Decimal(receipt.amount_xlm) <= Decimal(receipt.cap_xlm)
    # 3. The on-chain tx exists, carries the hash as memo-hash, and pays the
    #    claimed recipient the claimed amount from the claimed payer.
    server = _server(horizon_url)
    try:
        tx = server.transactions().transaction(receipt.tx_hash).call()
        ops = server.operations().for_transaction(receipt.tx_hash).call()["_embedded"]["records"]
    except Exception as exc:  # tx not found / Horizon error
        return Verification(False, checks, f"horizon lookup failed: {exc}")
    # Horizon returns hash memos base64-encoded; decode before comparing.
    memo_hex = ""
    if tx.get("memo_type") == "hash" and tx.get("memo"):
        try:
            memo_hex = base64.b64decode(tx["memo"]).hex()
        except Exception:
            memo_hex = ""
    checks["memo_hash_matches"] = memo_hex == receipt.work_hash
    payments = [op for op in ops if op.get("type") == "payment"]
    checks["payment_matches"] = any(
        op.get("from") == receipt.payer
        and op.get("to") == receipt.recipient
        and Decimal(op.get("amount", "0")) == Decimal(receipt.amount_xlm)
        and op.get("asset_type") == "native"
        for op in payments
    )
    ok = all(checks.values())
    failed = [name for name, passed in checks.items() if not passed]
    return Verification(ok, checks, "" if ok else f"failed: {', '.join(failed)}")


# -------------------------------------------------------------------- CLI
def cmd_demo(_args: argparse.Namespace) -> int:
    """One-command demo: fresh testnet accounts, capped pay, verify, tamper."""
    print("== AgentReceipt demo (Stellar testnet, no real funds) ==")
    payer, agent_wallet = Keypair.random(), Keypair.random()
    print(f"payer   {payer.public_key}")
    print(f"agent   {agent_wallet.public_key}")
    print("funding both via Friendbot...")
    fund_testnet(payer.public_key)
    fund_testnet(agent_wallet.public_key)

    caps = [Cap(agent="research-agent", task="*", max_xlm="5.0")]
    prompt = "Summarize why agent payments need receipts."
    result = "Payments without work-bound receipts cannot be audited after the fact."
    print(f"\ncap: research-agent <= 5.0 XLM per task; paying 1.5 XLM")
    receipt = pay_for_work(
        payer_secret=payer.secret,
        recipient=agent_wallet.public_key,
        amount_xlm="1.5",
        prompt=prompt,
        result=result,
        agent="research-agent",
        task_id=f"demo-{int(time.time())}",
        caps=caps,
    )
    path = receipt.save()
    print(f"work hash  {receipt.work_hash}")
    print(f"tx hash    {receipt.tx_hash}")
    print(f"explorer   https://stellar.expert/explorer/testnet/tx/{receipt.tx_hash}")
    print(f"receipt    {path}")

    print("\nverifying against Horizon (independent check)...")
    verdict = verify_receipt(receipt)
    for name, passed in verdict.checks.items():
        print(f"  {'PASS' if passed else 'FAIL'}  {name}")
    print(f"  => {'VERIFIED' if verdict.ok else 'REJECTED: ' + verdict.detail}")

    print("\ntamper test: change one byte of the result and re-verify...")
    tampered = Receipt(**{**asdict(receipt), "result": result[:-1] + "!"})
    verdict2 = verify_receipt(tampered)
    print(f"  => {'VERIFIED (BUG!)' if verdict2.ok else 'REJECTED as expected: ' + verdict2.detail}")

    print("\nover-budget test: try paying 10 XLM against the 5 XLM cap...")
    try:
        pay_for_work(
            payer_secret=payer.secret,
            recipient=agent_wallet.public_key,
            amount_xlm="10",
            prompt=prompt,
            result=result,
            agent="research-agent",
            task_id="demo-over-budget",
            caps=caps,
        )
        print("  => PAID (BUG!)")
    except ValueError as exc:
        print(f"  => blocked before signing: {exc}")

    ok = verdict.ok and not verdict2.ok
    print(f"\n{'DEMO OK' if ok else 'DEMO FAILED'}")
    return 0 if ok else 1


def cmd_pay(args: argparse.Namespace) -> int:
    secret = os.environ.get("AGENT_RECEIPT_SECRET")
    if not secret:
        print("set AGENT_RECEIPT_SECRET (testnet payer secret) in the environment", file=sys.stderr)
        return 2
    caps = load_caps(args.caps)
    receipt = pay_for_work(
        payer_secret=secret,
        recipient=args.recipient,
        amount_xlm=args.amount,
        prompt=args.prompt,
        result=args.result,
        agent=args.agent,
        task_id=args.task,
        caps=caps,
    )
    path = receipt.save()
    print(f"paid {receipt.amount_xlm} XLM  tx={receipt.tx_hash}  receipt={path}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    receipt = Receipt.load(args.receipt)
    verdict = verify_receipt(receipt)
    for name, passed in verdict.checks.items():
        print(f"{'PASS' if passed else 'FAIL'}  {name}")
    print("VERIFIED" if verdict.ok else f"REJECTED: {verdict.detail}")
    return 0 if verdict.ok else 1


def cmd_list(_args: argparse.Namespace) -> int:
    if not RECEIPTS_DIR.exists():
        print("no receipts yet")
        return 0
    for path in sorted(RECEIPTS_DIR.glob("*.json")):
        r = Receipt.load(path)
        print(f"{r.task_id}  agent={r.agent}  {r.amount_xlm} XLM (cap {r.cap_xlm})  tx={r.tx_hash[:16]}...")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-receipt", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="full testnet demo: fund, capped pay, verify, tamper")
    p = sub.add_parser("pay", help="pay an agent for completed work (cap-checked)")
    p.add_argument("--caps", default="caps.json")
    p.add_argument("--agent", required=True)
    p.add_argument("--task", required=True)
    p.add_argument("--recipient", required=True, help="agent Stellar public key")
    p.add_argument("--amount", required=True, help="XLM amount, e.g. 1.5")
    p.add_argument("--prompt", required=True)
    p.add_argument("--result", required=True)
    v = sub.add_parser("verify", help="verify a receipt bundle against Horizon")
    v.add_argument("receipt")
    sub.add_parser("list", help="list saved receipts")
    args = parser.parse_args(argv)
    return {"demo": cmd_demo, "pay": cmd_pay, "verify": cmd_verify, "list": cmd_list}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
