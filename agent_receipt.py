#!/usr/bin/env python3
"""AgentReceipt: budget-capped agent payments on Stellar, bound to the work.

An owner signs a spending policy (per-tx cap, daily cumulative cap, recipient
allowlist) with their Ed25519 key. When an agent finishes a task, the work is
bound into a canonical-JSON payload -- version, agent, task_id, recipient,
amount, cap, timestamp, prompt, result -- SHA-256 hashed, and the payment is
sent on Stellar with that hash as the transaction memo-hash (Stellar
memo-hash is exactly 32 bytes, so the full SHA-256 fits).

Anyone can later verify independently: recompute the hash, check the owner's
signature on the embedded policy (pin the owner key out-of-band), confirm the
cap/allowlist/cumulative limits from that signed policy, reject duplicate
task_ids (replay), and pull the transaction from Horizon to confirm the
memo-hash, payer, recipient and amount. Change one byte of the result, forge
a bigger cap, or replay a task_id and verification fails.

Testnet only by default. Secrets come from the environment, never the repo.
"""
from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import json
import os
import re
import sys
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

from stellar_sdk import Asset, HashMemo, Keypair, Network, Server, TransactionBuilder

HORIZON_TESTNET = "https://horizon-testnet.stellar.org"
FRIENDBOT = "https://friendbot.stellar.org"
RECEIPTS_DIR = Path(os.environ.get("AGENT_RECEIPT_DIR", "receipts"))
VERSION = 2
# Max |receipt.created_at - Horizon ledger time| before verification
# rejects the receipt as backdated (clock-skew allowance, seconds).
TIMESTAMP_TOLERANCE_SECONDS = 600


def canonical_json(obj) -> bytes:
    """Deterministic JSON encoding: sorted keys, tight separators, UTF-8.

    The web verifier (docs/index.html) reproduces this byte-for-byte.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _parse_amount(value: str) -> Decimal:
    """Parse a Stellar amount: finite, at most 7 decimal places (stroops)."""
    try:
        amount = Decimal(value)
    except (InvalidOperation, TypeError):
        raise ValueError(f"invalid amount: {value!r}")
    if not amount.is_finite():
        raise ValueError(f"amount must be finite: {value!r}")
    # Bound magnitude/exponent before any format(..., "f") expansion:
    # "1e999999" from an untrusted bundle must not allocate a huge string.
    if len(str(value)) > 50 or abs(amount.adjusted()) > 30:
        raise ValueError(f"amount magnitude out of range: {value!r}")
    if amount.normalize().as_tuple().exponent < -7:
        raise ValueError(f"amount has more than 7 decimal places: {value!r}")
    return amount


def normalize_amount(value: str) -> str:
    """Canonical amount string: "1.50" -> "1.5", "5.0" -> "5".

    Used everywhere an amount/cap enters a hash or signed policy, so the
    same numeric value always produces the same bytes in Python and JS.
    Rejects NaN/Infinity and precision beyond Stellar's 7 decimal places.
    """
    return format(_parse_amount(value).normalize(), "f")


def _amount(value: str) -> Decimal:
    amount = _parse_amount(value)
    if amount <= 0:
        raise ValueError("amount must be positive")
    return amount


# ----------------------------------------------------------------- policy
@dataclass
class AgentPolicy:
    max_per_tx_xlm: str
    daily_cap_xlm: str
    allowed_recipients: list[str] = field(default_factory=list)
    task_caps: dict[str, str] = field(default_factory=dict)  # task_id -> cap

    def __post_init__(self):
        # _amount (not just normalize) so zero/negative/NaN/Infinity caps
        # and >7-decimal precision are rejected when a policy is loaded.
        self.max_per_tx_xlm = normalize_amount(str(_amount(self.max_per_tx_xlm)))
        self.daily_cap_xlm = normalize_amount(str(_amount(self.daily_cap_xlm)))
        self.task_caps = {k: normalize_amount(str(_amount(v)))
                          for k, v in self.task_caps.items()}

    def cap_for(self, task_id: str) -> str:
        return self.task_caps.get(task_id, self.max_per_tx_xlm)


@dataclass
class Policy:
    """Owner-signed spending policy. `signature` is Ed25519 over the
    canonical JSON of every other field, base64-encoded."""
    owner: str  # owner Stellar public key (G...)
    agents: dict[str, AgentPolicy]
    version: int = VERSION
    policy_id: str = ""     # owner-chosen id; bump it when rotating policy
    valid_until: int = 0    # unix seconds; 0 = no expiry (not recommended)
    signature: str = ""

    def unsigned_dict(self) -> dict:
        d = asdict(self)
        d.pop("signature")
        return d

    def sign(self, owner_secret: str) -> "Policy":
        kp = Keypair.from_secret(owner_secret)
        if kp.public_key != self.owner:
            raise ValueError("owner secret does not match policy owner")
        self.signature = base64.b64encode(kp.sign(canonical_json(self.unsigned_dict()))).decode()
        return self

    def verify_signature(self) -> bool:
        if not self.signature:
            return False
        try:
            Keypair.from_public_key(self.owner).verify(
                canonical_json(self.unsigned_dict()),
                base64.b64decode(self.signature, validate=True))
            return True
        except Exception:
            return False

    def agent_policy(self, agent: str) -> AgentPolicy:
        try:
            return self.agents[agent]
        except KeyError:
            raise ValueError(f"no policy for agent={agent!r}")

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.write_text(json.dumps(asdict(self), indent=2) + "\n")
        return path

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        agents = {name: AgentPolicy(**ap) for name, ap in d["agents"].items()}
        return cls(owner=d["owner"], agents=agents,
                   version=d.get("version", VERSION),
                   policy_id=d.get("policy_id", ""),
                   valid_until=int(d.get("valid_until", 0)),
                   signature=d.get("signature", ""))

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_dict(json.loads(Path(path).read_text()))


# ---------------------------------------------------------------- hashing
def work_payload(*, agent: str, task_id: str, recipient: str, amount_xlm: str,
                 cap_xlm: str, timestamp: int, prompt: str, result: str) -> dict:
    return {
        "version": VERSION,
        "agent": agent,
        "task_id": task_id,
        "recipient": recipient,
        "amount_xlm": normalize_amount(amount_xlm),
        "cap_xlm": normalize_amount(cap_xlm),
        "timestamp": timestamp,
        "prompt": prompt,
        "result": result,
    }


def work_hash(**kwargs) -> str:
    """SHA-256 of the canonical-JSON work payload (see work_payload).

    Binding agent/task/recipient/amount/cap/timestamp into the hash kills
    delimiter collisions (prompt/result boundary shifting) and makes a
    receipt non-transferable to another task, recipient or amount.
    """
    return hashlib.sha256(canonical_json(work_payload(**kwargs))).hexdigest()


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
    owner: str
    policy: dict          # full signed policy, embedded for verification
    tx_hash: str
    network: str
    created_at: int       # unix seconds; also the hash payload timestamp
    version: int = VERSION

    def payload(self) -> dict:
        return work_payload(agent=self.agent, task_id=self.task_id,
                            recipient=self.recipient, amount_xlm=self.amount_xlm,
                            cap_xlm=self.cap_xlm, timestamp=self.created_at,
                            prompt=self.prompt, result=self.result)

    def recomputed_hash(self) -> str:
        return hashlib.sha256(canonical_json(self.payload())).hexdigest()

    def save(self, directory: Path = RECEIPTS_DIR) -> Path:
        # task_id becomes a filename: reject path separators/traversal so a
        # crafted task_id ("../x") can never write outside receipts/.
        if not re.fullmatch(r"[A-Za-z0-9_-]+", self.task_id or ""):
            raise ValueError(f"invalid task_id {self.task_id!r}: "
                             "only [A-Za-z0-9_-] allowed")
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        path = (directory / f"{self.task_id}.json").resolve()
        if path.parent != directory.resolve():
            raise ValueError(f"task_id {self.task_id!r} escapes receipts directory")
        path.write_text(json.dumps(asdict(self), indent=2) + "\n")
        return path

    @classmethod
    def load(cls, path: str | Path) -> "Receipt":
        return cls(**json.loads(Path(path).read_text()))


def _scan_receipts(directory: Path) -> list[Receipt]:
    """All parseable v2 receipts in a directory.

    Corrupt/foreign files are skipped for accounting but reported on
    stderr: silently dropping one would understate replay/daily totals.
    """
    out = []
    if directory and Path(directory).exists():
        for path in sorted(Path(directory).glob("*.json")):
            try:
                r = Receipt.load(path)
                if r.version == VERSION:
                    out.append(r)
                else:
                    print(f"warning: skipping {path}: unsupported receipt "
                          f"version {r.version!r} (not counted in replay/"
                          "daily-cap accounting)", file=sys.stderr)
            except Exception as exc:
                print(f"warning: skipping unreadable receipt {path}: {exc} "
                      "(not counted in replay/daily-cap accounting)",
                      file=sys.stderr)
                continue
    return out


def _utc_day(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


def spent_on_day(receipts: list[Receipt], agent: str, day: str,
                 exclude_tx: str = "", owner: str | None = None) -> Decimal:
    """Agent's total that UTC day; owner-filtered when the owner is known
    so two owners sharing one receipts/ folder don't mix daily caps.
    Unparseable amounts in foreign receipts are ignored here (they fail
    their own verification) instead of crashing the accounting."""
    total = Decimal("0")
    for r in receipts:
        if r.agent != agent or _utc_day(r.created_at) != day \
                or r.tx_hash == exclude_tx \
                or (owner is not None and r.owner != owner):
            continue
        try:
            amt = Decimal(r.amount_xlm)
        except Exception:
            continue
        if amt.is_finite() and amt > 0:
            total += amt
    return total


def enforce_policy(policy: Policy, *, agent: str, task_id: str, recipient: str,
                   amount_xlm: str, receipts_dir: Path | None = RECEIPTS_DIR,
                   now: int | None = None) -> str:
    """All pre-signing checks. Returns the applicable per-tx cap.

    Raises ValueError on: bad/forged policy signature, unknown agent,
    recipient not allowlisted, amount over per-tx cap, cumulative daily
    cap exceeded, or duplicate task_id (replay).
    """
    if policy.version != VERSION:
        raise ValueError(f"unsupported policy version {policy.version!r} "
                         f"(this client speaks version {VERSION})")
    if not policy.verify_signature():
        raise ValueError("policy signature invalid (forged or unsigned policy)")
    if not policy.valid_until:
        print("warning: policy has no expiry (valid_until=0): it stays "
              "valid until rotated; set valid_until to bound it",
              file=sys.stderr)
    if policy.valid_until and (now if now is not None else int(time.time())) > policy.valid_until:
        raise ValueError(f"policy {policy.policy_id or '(unnamed)'} expired at "
                         f"{policy.valid_until} (valid_until); owner must re-sign")
    ap = policy.agent_policy(agent)
    amount = _amount(amount_xlm)
    # Fail-closed: an empty allowlist allows nobody (matches the Soroban
    # contract's EmptyAllowlist), it does not mean "anyone".
    if recipient not in ap.allowed_recipients:
        raise ValueError(f"recipient {recipient} not in allowlist for agent={agent!r}")
    cap = ap.cap_for(task_id)
    if amount > Decimal(cap):
        raise ValueError(f"over budget: {amount} XLM exceeds cap {cap} XLM "
                         f"for agent={agent!r} task={task_id!r}")
    existing = _scan_receipts(receipts_dir) if receipts_dir else []
    if any(r.task_id == task_id for r in existing):
        raise ValueError(f"duplicate task_id {task_id!r}: already paid (replay rejected)")
    day = _utc_day(now if now is not None else int(time.time()))
    already = spent_on_day(existing, agent, day, owner=policy.owner)
    if already + amount > Decimal(ap.daily_cap_xlm):
        raise ValueError(
            f"cumulative daily cap exceeded: {already} + {amount} XLM "
            f"> daily cap {ap.daily_cap_xlm} XLM for agent={agent!r} on {day}")
    return cap


# ------------------------------------------------------------------ chain
def _server(horizon_url: str) -> Server:
    server = Server(horizon_url)
    server._client.num_retries = 0
    server._client.post_timeout = 15
    server._client.request_timeout = 15
    return server


def fund_testnet(public_key: str) -> None:
    """Fund a testnet account via Friendbot (testnet XLM has no value)."""
    url = f"{FRIENDBOT}/?addr={public_key}"
    req = urllib.request.Request(url, headers={"User-Agent": "agent-receipt/2.0"})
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
    policy: Policy,
    receipts_dir: Path | None = RECEIPTS_DIR,
    horizon_url: str = HORIZON_TESTNET,
) -> Receipt:
    """Enforce the signed policy, then pay with memo-hash = SHA-256(payload)."""
    now = int(time.time())
    amount_xlm = normalize_amount(amount_xlm)
    cap = enforce_policy(policy, agent=agent, task_id=task_id, recipient=recipient,
                         amount_xlm=amount_xlm, receipts_dir=receipts_dir, now=now)
    digest = work_hash(agent=agent, task_id=task_id, recipient=recipient,
                       amount_xlm=amount_xlm, cap_xlm=cap, timestamp=now,
                       prompt=prompt, result=result)
    payer = Keypair.from_secret(payer_secret)
    server = _server(horizon_url)
    account = server.load_account(payer.public_key)
    tx = (
        TransactionBuilder(source_account=account,
                           network_passphrase=Network.TESTNET_NETWORK_PASSPHRASE,
                           base_fee=100)
        .append_payment_op(destination=recipient, asset=Asset.native(), amount=amount_xlm)
        .add_memo(HashMemo(bytes.fromhex(digest)))
        .set_timeout(60)
        .build()
    )
    tx.sign(payer)
    # Resubmitting the same signed envelope is safe: same sequence number,
    # so Horizon can never apply it twice.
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
    receipt = Receipt(
        task_id=task_id, agent=agent, prompt=prompt, result=result,
        work_hash=digest, payer=payer.public_key, recipient=recipient,
        amount_xlm=amount_xlm, cap_xlm=cap, owner=policy.owner,
        policy=asdict(policy), tx_hash=response["hash"], network="testnet",
        created_at=now,
    )
    # Record in the local ledger here, not just in CLI/decorator callers:
    # a direct library call must not leave replay/daily accounting blind.
    if receipts_dir:
        receipt.save(receipts_dir)
    return receipt


@dataclass
class Verification:
    ok: bool
    # True = PASS, False = FAIL, None = SKIP (not checked, e.g. no receipt
    # history supplied). "owner_pinned"/"policy_expiry_set" False are
    # warnings, not failures: verification still ran, just weaker.
    checks: dict[str, bool | None]
    detail: str = ""


def _all_operations(server, tx_hash: str) -> list[dict]:
    """Every operation of a tx, following Horizon pagination (the default
    page is only 10 records)."""
    builder = server.operations().for_transaction(tx_hash)
    if hasattr(builder, "limit"):
        builder = builder.limit(200)
    page = builder.call()
    records = list(page.get("_embedded", {}).get("records", []))
    for _ in range(10):  # hard cap: a payment tx never needs more pages
        if not page.get("_links", {}).get("next", {}).get("href") \
                or not hasattr(builder, "next"):
            break
        page = builder.next()
        batch = page.get("_embedded", {}).get("records", [])
        if not batch:
            break
        records.extend(batch)
    return records


def verify_receipt(receipt: Receipt, horizon_url: str = HORIZON_TESTNET,
                   expected_owner: str | None = None,
                   receipts_dir: Path | None = RECEIPTS_DIR,
                   check_chain: bool = True) -> Verification:
    """Independently verify a receipt. No trust in the payer.

    Pin `expected_owner` out-of-band: the embedded policy is checked against
    that key, so a payer cannot swap in their own owner+policy pair.
    """
    checks: dict[str, bool | None] = {}
    warnings: list[str] = []
    # Fetch the ledger tx up front: expiry/daily-cap checks must use
    # Horizon's ledger time, not payer-written receipt.created_at, or a
    # payer could backdate created_at past valid_until / into yesterday.
    tx = ops = None
    ledger_ts: int | None = None
    if check_chain:
        server = _server(horizon_url)
        try:
            tx = server.transactions().transaction(receipt.tx_hash).call()
            ops = _all_operations(server, receipt.tx_hash)
        except Exception as exc:
            checks["timestamp_matches_ledger"] = False
            return Verification(False, checks, f"horizon lookup failed: {exc}")
        try:
            ledger_ts = int(datetime.fromisoformat(
                str(tx["created_at"]).replace("Z", "+00:00")).timestamp())
        except Exception:
            ledger_ts = None
    # Payment time for policy checks: ledger time when available.
    payment_ts = ledger_ts if ledger_ts is not None else receipt.created_at
    if check_chain and ledger_ts is None:
        warnings.append("Horizon tx has no parseable created_at: expiry/"
                        "daily-cap checks fell back to receipt.created_at")
    # 0. Format versions must be ones this verifier understands.
    checks["receipt_version_supported"] = receipt.version == VERSION
    # Pinning is what stops an attacker swapping in their own owner+policy
    # pair; without it, say so loudly instead of silently passing.
    checks["owner_pinned"] = expected_owner is not None
    if expected_owner is None:
        warnings.append("owner NOT pinned (pass expected_owner/--owner): "
                        "policy checked against embedded owner only")
    checks["network_matches"] = receipt.network == "testnet"
    # 1. Work payload still hashes to the claimed digest (tamper detection).
    try:
        checks["hash_matches_work"] = \
            receipt.recomputed_hash() == receipt.work_hash
    except Exception:
        checks["hash_matches_work"] = False  # e.g. unparseable amount
    # 2. Embedded policy carries a valid owner signature, owner matches the
    #    receipt, and (if pinned) the expected owner.
    try:
        policy = Policy.from_dict(receipt.policy)
        ap = policy.agents.get(receipt.agent)
    except Exception:
        policy, ap = None, None
    checks["policy_version_supported"] = bool(policy and policy.version == VERSION)
    checks["policy_signature_valid"] = bool(
        policy and policy.verify_signature() and policy.owner == receipt.owner
        and (expected_owner is None or policy.owner == expected_owner))
    # 3. Cap in the receipt is exactly the signed policy's cap, amount within.
    #    valid_until=0 means "no expiry": allowed, but flagged, never silent.
    checks["policy_expiry_set"] = bool(policy and policy.valid_until)
    if policy and not policy.valid_until:
        warnings.append("policy has no expiry (valid_until=0): valid until "
                        "rotated; expiry check is vacuous")
    checks["policy_not_expired"] = bool(
        policy and (not policy.valid_until
                    or payment_ts <= policy.valid_until))
    # Amount/cap from an untrusted bundle: NaN/negative/zero/garbage must
    # fail verification, never crash it or slip past "<= cap".
    try:
        amount = _amount(str(receipt.amount_xlm))
        cap = _amount(str(receipt.cap_xlm))
        signed_cap = _amount(ap.cap_for(receipt.task_id)) if ap else None
    except Exception:
        amount = cap = signed_cap = None
    checks["within_signed_cap"] = bool(
        ap and amount is not None and cap == signed_cap and amount <= cap)
    # 4. Recipient is on the signed allowlist (empty = nobody, fail-closed,
    #    matching the Soroban contract's EmptyAllowlist).
    checks["recipient_allowlisted"] = bool(
        ap and receipt.recipient in ap.allowed_recipients)
    # 5. Replay + cumulative: no other receipt reuses this task_id, and the
    #    agent's total that UTC day stays within the signed daily cap.
    #    Without a receipts directory there is no history to check against:
    #    report SKIP, never a false PASS.
    if receipts_dir is None:
        checks["task_id_unique"] = None
        checks["within_daily_cap"] = None
        warnings.append("receipt history not supplied (receipts_dir=None): "
                        "task_id uniqueness and daily cap NOT checked")
    else:
        others = [r for r in _scan_receipts(receipts_dir)
                  if r.tx_hash != receipt.tx_hash]
        checks["task_id_unique"] = not any(r.task_id == receipt.task_id for r in others)
        if ap and amount is not None:
            total = spent_on_day(others, receipt.agent, _utc_day(payment_ts),
                                 owner=receipt.owner) + amount
            checks["within_daily_cap"] = total <= Decimal(ap.daily_cap_xlm)
        else:
            checks["within_daily_cap"] = False
    if check_chain:
        # 6. On-chain tx carries the hash as memo-hash and pays as claimed.
        #    created_at is bound into the work hash, so it must also agree
        #    with ledger time (small clock-skew tolerance): backdating the
        #    receipt to dodge expiry/daily-cap fails here.
        checks["timestamp_matches_ledger"] = bool(
            ledger_ts is not None
            and abs(receipt.created_at - ledger_ts)
            <= TIMESTAMP_TOLERANCE_SECONDS)
        memo_hex = ""
        if tx.get("memo_type") == "hash" and tx.get("memo"):
            try:
                memo_hex = base64.b64decode(tx["memo"], validate=True).hex()
            except Exception:
                memo_hex = ""
        checks["tx_successful"] = tx.get("successful") is True
        checks["memo_hash_matches"] = memo_hex == receipt.work_hash
        payments = [op for op in ops if op.get("type") == "payment"]
        # Exactly one operation total, and it is the claimed payment from
        # the claimed payer (tx source must also be the payer): a smuggled
        # path_payment/account_merge/extra payment fails verification.
        try:
            op_amount = Decimal(str(payments[0].get("amount", "0"))) \
                if len(payments) == 1 else None
        except Exception:
            op_amount = None
        checks["payment_matches"] = bool(
            checks["tx_successful"]
            and tx.get("source_account") == receipt.payer
            and len(ops) == 1 and len(payments) == 1
            and payments[0].get("from") == receipt.payer
            and payments[0].get("to") == receipt.recipient
            and amount is not None and op_amount == amount
            and payments[0].get("asset_type") == "native")
    else:
        checks["timestamp_matches_ledger"] = None
        warnings.append("chain not checked (check_chain=False): receipt "
                        "timestamp NOT cross-checked against ledger time")
    failed = [name for name, passed in checks.items()
              if passed is False
              and name not in ("owner_pinned", "policy_expiry_set")]
    ok = not failed
    detail_parts = []
    if failed:
        detail_parts.append(f"failed: {', '.join(failed)}")
    detail_parts.extend(f"warning: {w}" for w in warnings)
    return Verification(ok, checks, "; ".join(detail_parts))


# ----------------------------------------------------------- agent wrapper
def receipted_task(*, agent: str, task_id: str, recipient: str, amount_xlm: str,
                   policy: Policy, payer_secret: str,
                   receipts_dir: Path | None = RECEIPTS_DIR):
    """Decorator: run a task function(prompt)->result, pay for it under the
    signed policy, save the receipt, and return (result, receipt).

        @receipted_task(agent="research-agent", task_id="report-1",
                        recipient=AGENT_WALLET, amount_xlm="1.5",
                        policy=policy, payer_secret=os.environ["..."])
        def summarize(prompt): ...
    """
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(prompt: str):
            result = fn(prompt)
            receipt = pay_for_work(
                payer_secret=payer_secret, recipient=recipient,
                amount_xlm=amount_xlm, prompt=prompt, result=result,
                agent=agent, task_id=task_id, policy=policy,
                receipts_dir=receipts_dir)
            return result, receipt  # pay_for_work already saved it
        return wrapper
    return decorator


def _check_label(name: str, passed: bool | None) -> str:
    if passed is None:
        return "SKIP"
    if name in ("owner_pinned", "policy_expiry_set") and not passed:
        return "WARN"
    return "PASS" if passed else "FAIL"


# -------------------------------------------------------------------- CLI
def _demo_policy(owner: Keypair, agent_wallet: str) -> Policy:
    return Policy(owner=owner.public_key, policy_id="demo-policy-1",
                  valid_until=int(time.time()) + 30 * 86_400, agents={
        "research-agent": AgentPolicy(
            max_per_tx_xlm="5.0", daily_cap_xlm="12.0",
            allowed_recipients=[agent_wallet],
            task_caps={"big-report": "20.0"})}).sign(owner.secret)


def cmd_demo(_args: argparse.Namespace) -> int:
    """One-command demo: signed policy, capped pay, verify, attack tests."""
    print("== AgentReceipt demo (Stellar testnet, no real funds) ==")
    owner, payer, agent_wallet = Keypair.random(), Keypair.random(), Keypair.random()
    print(f"owner   {owner.public_key}")
    print(f"payer   {payer.public_key}")
    print(f"agent   {agent_wallet.public_key}")
    print("funding payer + agent via Friendbot...")
    fund_testnet(payer.public_key)
    fund_testnet(agent_wallet.public_key)

    policy = _demo_policy(owner, agent_wallet.public_key)
    print("\npolicy: research-agent <= 5.0 XLM/tx, <= 12.0 XLM/day, "
          "allowlist = agent wallet only (owner-signed)")
    prompt = "Summarize why agent payments need receipts."
    result = "Payments without work-bound receipts cannot be audited after the fact."
    receipt = pay_for_work(
        payer_secret=payer.secret, recipient=agent_wallet.public_key,
        amount_xlm="1.5", prompt=prompt, result=result,
        agent="research-agent", task_id=f"demo-{int(time.time())}", policy=policy)
    path = RECEIPTS_DIR / f"{receipt.task_id}.json"  # saved by pay_for_work
    print(f"work hash  {receipt.work_hash}")
    print(f"tx hash    {receipt.tx_hash}")
    print(f"explorer   https://stellar.expert/explorer/testnet/tx/{receipt.tx_hash}")
    print(f"receipt    {path}")

    print("\nverifying against Horizon (owner pinned)...")
    verdict = verify_receipt(receipt, expected_owner=owner.public_key)
    for name, passed in verdict.checks.items():
        print(f"  {_check_label(name, passed)}  {name}")
    print(f"  => {'VERIFIED' if verdict.ok else 'REJECTED: ' + verdict.detail}")

    attacks = []
    print("\nattack 1: change one byte of the result...")
    tampered = Receipt(**{**asdict(receipt), "result": result[:-1] + "!"})
    v = verify_receipt(tampered, expected_owner=owner.public_key)
    attacks.append(not v.ok)
    print(f"  => {'REJECTED as expected: ' + v.detail if not v.ok else 'VERIFIED (BUG!)'}")

    print("attack 2: forge a bigger cap in the embedded policy...")
    forged_policy = json.loads(json.dumps(receipt.policy))
    forged_policy["agents"]["research-agent"]["max_per_tx_xlm"] = "100.0"
    forged = Receipt(**{**asdict(receipt), "policy": forged_policy, "cap_xlm": "100.0"})
    v = verify_receipt(forged, expected_owner=owner.public_key)
    attacks.append(not v.ok and not v.checks["policy_signature_valid"])
    print(f"  => {'REJECTED as expected: ' + v.detail if not v.ok else 'VERIFIED (BUG!)'}")

    print("attack 3: replay the same task_id...")
    try:
        pay_for_work(payer_secret=payer.secret, recipient=agent_wallet.public_key,
                     amount_xlm="1.5", prompt=prompt, result=result,
                     agent="research-agent", task_id=receipt.task_id, policy=policy)
        attacks.append(False)
        print("  => PAID AGAIN (BUG!)")
    except ValueError as exc:
        attacks.append(True)
        print(f"  => blocked before signing: {exc}")

    print("attack 4: pay a non-allowlisted recipient...")
    try:
        pay_for_work(payer_secret=payer.secret, recipient=Keypair.random().public_key,
                     amount_xlm="1.0", prompt=prompt, result=result,
                     agent="research-agent", task_id=f"demo-rogue-{int(time.time())}",
                     policy=policy)
        attacks.append(False)
        print("  => PAID (BUG!)")
    except ValueError as exc:
        attacks.append(True)
        print(f"  => blocked before signing: {exc}")

    print("attack 5: over-budget 10 XLM against the 5 XLM cap...")
    try:
        pay_for_work(payer_secret=payer.secret, recipient=agent_wallet.public_key,
                     amount_xlm="10", prompt=prompt, result=result,
                     agent="research-agent", task_id=f"demo-over-{int(time.time())}",
                     policy=policy)
        attacks.append(False)
        print("  => PAID (BUG!)")
    except ValueError as exc:
        attacks.append(True)
        print(f"  => blocked before signing: {exc}")

    ok = verdict.ok and all(attacks)
    print(f"\n{'DEMO OK' if ok else 'DEMO FAILED'}")
    return 0 if ok else 1


def cmd_sign_policy(args: argparse.Namespace) -> int:
    secret = os.environ.get("AGENT_RECEIPT_OWNER_SECRET")
    if not secret:
        print("set AGENT_RECEIPT_OWNER_SECRET (owner secret) in the environment",
              file=sys.stderr)
        return 2
    policy = Policy.load(args.policy).sign(secret)
    policy.save(args.policy)
    print(f"signed policy for owner {policy.owner}: {args.policy}")
    return 0


def cmd_pay(args: argparse.Namespace) -> int:
    secret = os.environ.get("AGENT_RECEIPT_SECRET")
    if not secret:
        print("set AGENT_RECEIPT_SECRET (testnet payer secret) in the environment",
              file=sys.stderr)
        return 2
    receipt = pay_for_work(
        payer_secret=secret, recipient=args.recipient, amount_xlm=args.amount,
        prompt=args.prompt, result=args.result, agent=args.agent,
        task_id=args.task, policy=Policy.load(args.policy))
    path = RECEIPTS_DIR / f"{receipt.task_id}.json"  # saved by pay_for_work
    print(f"paid {receipt.amount_xlm} XLM  tx={receipt.tx_hash}  receipt={path}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    receipt = Receipt.load(args.receipt)
    verdict = verify_receipt(receipt, expected_owner=args.owner)
    for name, passed in verdict.checks.items():
        print(f"{_check_label(name, passed)}  {name}")
    if verdict.ok and verdict.detail:
        print(f"VERIFIED ({verdict.detail})")
    else:
        print("VERIFIED" if verdict.ok else f"REJECTED: {verdict.detail}")
    return 0 if verdict.ok else 1


def cmd_list(_args: argparse.Namespace) -> int:
    receipts = _scan_receipts(RECEIPTS_DIR)
    if not receipts:
        print("no receipts yet")
        return 0
    for r in receipts:
        print(f"{r.task_id}  agent={r.agent}  {r.amount_xlm} XLM (cap {r.cap_xlm})  "
              f"tx={r.tx_hash[:16]}...")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-receipt", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="full testnet demo: signed policy, pay, verify, attacks")
    s = sub.add_parser("sign-policy", help="sign policy.json with AGENT_RECEIPT_OWNER_SECRET")
    s.add_argument("--policy", default="policy.json")
    p = sub.add_parser("pay", help="pay an agent for completed work (policy-enforced)")
    p.add_argument("--policy", default="policy.json")
    p.add_argument("--agent", required=True)
    p.add_argument("--task", required=True)
    p.add_argument("--recipient", required=True, help="agent Stellar public key")
    p.add_argument("--amount", required=True, help="XLM amount, e.g. 1.5")
    p.add_argument("--prompt", required=True)
    p.add_argument("--result", required=True)
    v = sub.add_parser("verify", help="verify a receipt bundle against Horizon")
    v.add_argument("receipt")
    v.add_argument("--owner", default=None,
                   help="pin the expected owner public key (recommended)")
    sub.add_parser("list", help="list saved receipts")
    args = parser.parse_args(argv)
    return {"demo": cmd_demo, "sign-policy": cmd_sign_policy, "pay": cmd_pay,
            "verify": cmd_verify, "list": cmd_list}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
