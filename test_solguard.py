"""Automated verification suite for SolGuard MVP."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from solguard import (
    LAMPORTS_PER_SOL,
    GuardrailEngine,
    SolanaRpc,
    b58decode,
    b58encode,
    generate_ephemeral_encrypted_keypair,
    is_valid_solana_address,
)


def main() -> None:
    # 1. Base58 & encrypted Ed25519 vault check
    assert b58encode(b"\x00" * 32) == "1" * 32
    assert b58decode("1" * 32) == b"\x00" * 32
    kp = generate_ephemeral_encrypted_keypair("unit-test-passphrase")
    assert is_valid_solana_address(kp["address"])
    assert kp["cipher"] == "AES-256-GCM"

    # 2. Programmable guardrail policy enforcement
    with tempfile.TemporaryDirectory() as td:
        eng = GuardrailEngine(Path(td) / "test.db")
        recipient = kp["address"]
        eng.set_policy(
            "agent-1",
            max_tx_sol=0.2,
            max_daily_sol=0.35,
            max_priority_microlamports=50_000,
            allowlist=[recipient],
        )
        r1 = eng.evaluate_spend("agent-1", recipient, int(0.15 * LAMPORTS_PER_SOL), 10_000)
        assert r1["decision"] == "ALLOW", r1

        r2 = eng.evaluate_spend("agent-1", recipient, int(0.25 * LAMPORTS_PER_SOL), 10_000)
        assert r2["decision"] == "DENY" and "per_tx_cap" in r2["reason"], r2

        r3 = eng.evaluate_spend("agent-1", recipient, int(0.15 * LAMPORTS_PER_SOL), 90_000)
        assert r3["decision"] == "DENY" and "priority_fee_cap" in r3["reason"], r3

        r4 = eng.evaluate_spend("agent-1", recipient, int(0.15 * LAMPORTS_PER_SOL), 10_000)
        assert r4["decision"] == "ALLOW", r4

        r5 = eng.evaluate_spend("agent-1", recipient, int(0.10 * LAMPORTS_PER_SOL), 10_000)
        assert r5["decision"] == "DENY" and "daily_cap" in r5["reason"], r5

        r6 = eng.evaluate_spend("agent-1", "11111111111111111111111111111111", int(0.05 * LAMPORTS_PER_SOL), 5_000)
        assert r6["decision"] == "DENY" and "allowlist" in r6["reason"], r6

    # 3. Live Solana Mainnet RPC check
    rpc = SolanaRpc("mainnet")
    tel = rpc.get_network_telemetry()
    wal = rpc.get_wallet_balances("4Pq7k3vTr9zXMKuQg4nA17JoVaywwSa4p28HvDV3LcvG")
    assert tel["slot"] > 0

    print(
        json.dumps(
            {
                "vault_crypto": "PASS",
                "guardrails_6_cases": "PASS",
                "live_solana_mainnet": tel,
                "watched_wallet": wal,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
