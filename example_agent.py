#!/usr/bin/env python3
"""Example: wrap a real agent task so payment + receipt happen automatically.

    export AGENT_RECEIPT_SECRET=S...        # testnet payer secret
    export AGENT_WALLET=G...                # agent wallet (must be allowlisted)
    .venv/bin/python example_agent.py

The task function does the work; @receipted_task enforces the owner-signed
policy, pays on Stellar testnet with the work hash as memo-hash, and saves
the receipt bundle. Over-budget / non-allowlisted / replayed task_ids are
blocked before signing.
"""
import os

from agent_receipt import Policy, receipted_task

policy = Policy.load("policy.json")  # owner-signed, see policy.example.json


@receipted_task(
    agent="research-agent",
    task_id="example-summary-1",
    recipient=os.environ["AGENT_WALLET"],
    amount_xlm="1.5",
    policy=policy,
    payer_secret=os.environ["AGENT_RECEIPT_SECRET"],
)
def summarize(prompt: str) -> str:
    # Replace with a real model/API call.
    return f"Summary of: {prompt[:60]}... (done)"


if __name__ == "__main__":
    result, receipt = summarize("Summarize why agent payments need receipts.")
    print(result)
    print(f"paid {receipt.amount_xlm} XLM  tx={receipt.tx_hash}")
    print(f"verify: .venv/bin/python agent_receipt.py verify receipts/{receipt.task_id}.json --owner {receipt.owner}")
