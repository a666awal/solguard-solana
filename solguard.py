"""SolGuard — Local-First Solana Autonomous Agent Treasury & Guardrail Engine.

Zero external npm/Solana-SDK bloat (stdlib + cryptography). Connects live to
Solana Mainnet/Devnet JSON-RPC, monitors SOL + SPL balances and priority fees,
enforces programmable agent spending guardrails backed by SQLite, and serves a
real-time local dashboard.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import secrets
import sqlite3
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "solguard.db"

SOLANA_RPCS = {
    "mainnet": [
        "https://solana-rpc.publicnode.com",
        "https://api.mainnet-beta.solana.com",
    ],
    "devnet": [
        "https://api.devnet.solana.com",
    ],
}

# Well-known Solana Mainnet mints
KNOWN_MINTS = {
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": ("USDC", 6),
    "2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH": ("USDG", 6),
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB": ("USDT", 6),
    "nosXBVoaCTtYdLvKY6Csb4AC8JCdQKKAaWYtx2ZMoo7": ("NOS", 6),
}

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
LAMPORTS_PER_SOL = 1_000_000_000


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out: list[str] = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(_B58[r])
    return ("1" * (len(data) - len(data.lstrip(b"\x00")))) + "".join(reversed(out))


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return (b"\x00" * (len(s) - len(s.lstrip("1")))) + raw


def is_valid_solana_address(addr: str) -> bool:
    try:
        return len(b58decode(addr)) == 32
    except Exception:
        return False


class SolanaRpc:
    def __init__(self, network: str = "mainnet", timeout: float = 10.0) -> None:
        self.network = network
        self.rpcs = list(SOLANA_RPCS[network])
        self.timeout = timeout
        self._id = 0

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        self._id += 1
        body = json.dumps(
            {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or []}
        ).encode("utf-8")
        last_err: Exception | None = None
        for idx, url in enumerate(self.rpcs):
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "solguard/1.0"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    parsed = json.loads(resp.read().decode("utf-8"))
                if "error" in parsed and parsed["error"]:
                    raise RuntimeError(f"RPC error: {parsed['error']}")
                if idx > 0:
                    self.rpcs.insert(0, self.rpcs.pop(idx))
                return parsed["result"]
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"All Solana {self.network} RPCs failed for {method}: {last_err}")

    def get_network_telemetry(self) -> dict[str, Any]:
        slot = int(self.call("getSlot"))
        epoch = self.call("getEpochInfo")
        raw_fees = self.call("getRecentPrioritizationFees", [])
        fees = sorted(int(f["prioritizationFee"]) for f in raw_fees if "prioritizationFee" in f)
        p50 = fees[len(fees) // 2] if fees else 0
        p90 = fees[int(len(fees) * 0.9)] if fees else 0
        return {
            "network": self.network,
            "slot": slot,
            "epoch": epoch.get("epoch"),
            "slot_index": epoch.get("slotIndex"),
            "slots_in_epoch": epoch.get("slotsInEpoch"),
            "priority_fee_p50_microlamports": p50,
            "priority_fee_p90_microlamports": p90,
            "sample_count": len(fees),
        }

    def get_wallet_balances(self, address: str) -> dict[str, Any]:
        bal_lamports = int(self.call("getBalance", [address])["value"])
        tokens: list[dict[str, Any]] = []
        spl_note = "ok"
        try:
            spl_resp = self.call(
                "getTokenAccountsByOwner",
                [
                    address,
                    {"programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"},
                    {"encoding": "jsonParsed"},
                ],
            )
            for acc in spl_resp.get("value", []):
                info = acc["account"]["data"]["parsed"]["info"]
                mint = info["mint"]
                tok_amt = info["tokenAmount"]
                sym, _ = KNOWN_MINTS.get(mint, (mint[:6] + "...", int(tok_amt.get("decimals", 0))))
                tokens.append(
                    {
                        "mint": mint,
                        "symbol": sym,
                        "amount_raw": tok_amt["amount"],
                        "ui_amount": tok_amt.get("uiAmountString", "0"),
                    }
                )
        except Exception as exc:
            spl_note = f"skipped_public_rpc_limit: {exc}"
        return {
            "address": address,
            "sol_lamports": bal_lamports,
            "sol": round(bal_lamports / LAMPORTS_PER_SOL, 9),
            "spl_tokens": tokens,
            "spl_status": spl_note,
        }


class GuardrailEngine:
    """SQLite-backed programmable policy engine for autonomous Solana agents."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(str(self.db_path), timeout=15.0)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL;")
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()

    def _init_db(self) -> None:
        with self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS policies (
                    agent_id TEXT PRIMARY KEY,
                    max_tx_lamports INTEGER NOT NULL,
                    max_daily_lamports INTEGER NOT NULL,
                    max_priority_microlamports INTEGER NOT NULL,
                    allowlist_json TEXT NOT NULL,
                    circuit_open INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    lamports INTEGER NOT NULL,
                    priority_fee INTEGER NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def set_policy(
        self,
        agent_id: str,
        max_tx_sol: float = 0.25,
        max_daily_sol: float = 1.0,
        max_priority_microlamports: int = 250_000,
        allowlist: list[str] | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO policies (
                    agent_id, max_tx_lamports, max_daily_lamports,
                    max_priority_microlamports, allowlist_json, circuit_open, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    max_tx_lamports = excluded.max_tx_lamports,
                    max_daily_lamports = excluded.max_daily_lamports,
                    max_priority_microlamports = excluded.max_priority_microlamports,
                    allowlist_json = excluded.allowlist_json,
                    updated_at = excluded.updated_at
                """,
                (
                    agent_id,
                    int(max_tx_sol * LAMPORTS_PER_SOL),
                    int(max_daily_sol * LAMPORTS_PER_SOL),
                    int(max_priority_microlamports),
                    json.dumps(allowlist or []),
                    now,
                ),
            )
        return self.get_policy(agent_id)

    def get_policy(self, agent_id: str) -> dict[str, Any]:
        with self._conn() as c:
            row = c.execute("SELECT * FROM policies WHERE agent_id = ?", (agent_id,)).fetchone()
            if row is None:
                return self.set_policy(agent_id)
            d = dict(row)
            d["allowlist"] = json.loads(d.pop("allowlist_json"))
            return d

    def evaluate_spend(
        self,
        agent_id: str,
        recipient: str,
        lamports: int,
        priority_microlamports: int,
    ) -> dict[str, Any]:
        pol = self.get_policy(agent_id)
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        if not is_valid_solana_address(recipient):
            decision, reason = "DENY", "invalid_solana_base58_address"
        elif pol["circuit_open"]:
            decision, reason = "DENY", "circuit_breaker_open"
        elif lamports <= 0:
            decision, reason = "DENY", "non_positive_amount"
        elif lamports > pol["max_tx_lamports"]:
            decision, reason = "DENY", f"exceeds_per_tx_cap({lamports}>{pol['max_tx_lamports']})"
        elif priority_microlamports > pol["max_priority_microlamports"]:
            decision, reason = "DENY", f"exceeds_priority_fee_cap({priority_microlamports}>{pol['max_priority_microlamports']})"
        elif pol["allowlist"] and recipient not in pol["allowlist"]:
            decision, reason = "DENY", "recipient_not_in_allowlist"
        else:
            with self._conn() as c:
                spent = c.execute(
                    """
                    SELECT COALESCE(SUM(lamports), 0)
                    FROM audit_log
                    WHERE agent_id = ? AND decision = 'ALLOW' AND substr(created_at, 1, 10) = ?
                    """,
                    (agent_id, today),
                ).fetchone()[0]
            if spent + lamports > pol["max_daily_lamports"]:
                decision, reason = "DENY", f"exceeds_daily_cap({spent + lamports}>{pol['max_daily_lamports']})"
            else:
                decision, reason = "ALLOW", "within_guardrails"

        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO audit_log (agent_id, recipient, lamports, priority_fee, decision, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (agent_id, recipient, int(lamports), int(priority_microlamports), decision, reason, now),
            )
        return {
            "agent_id": agent_id,
            "recipient": recipient,
            "sol": lamports / LAMPORTS_PER_SOL,
            "decision": decision,
            "reason": reason,
            "timestamp": now,
        }

    def recent_audits(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]


def generate_ephemeral_encrypted_keypair(passphrase: str) -> dict[str, Any]:
    """Generate an Ed25519 Solana wallet encrypted with AES-256-GCM (PBKDF2-SHA256)."""
    sk = Ed25519PrivateKey.generate()
    seed = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=32)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, seed + pub, b"solguard-v1")
    return {
        "address": b58encode(pub),
        "cipher": "AES-256-GCM",
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


_DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SolGuard — Solana Agent Treasury Guardrails</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b0f1a;color:#e2e8f0;margin:0;padding:24px}
.wrap{max-width:1040px;margin:0 auto}
h1{color:#14f195;margin:0 0 8px} .sub{color:#94a3b8;margin:0 0 24px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin-bottom:20px}
.card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:18px}
.k{font-size:12px;text-transform:uppercase;color:#38bdf8;letter-spacing:.05em}
.v{font-size:24px;font-weight:700;margin-top:6px;word-break:break-all}
pre{background:#090d16;border:1px solid #1e293b;padding:14px;border-radius:10px;overflow:auto;font-size:13px}
</style></head><body><div class="wrap">
<h1>SolGuard — Solana Autonomous Agent Treasury</h1>
<p class="sub">Local-First Ed25519 Vault · Live Mainnet RPC Telemetry · Programmable Spending Guardrails</p>
<div class="grid" id="cards"></div>
<div class="card"><div class="k">Live JSON State (/api/status)</div><pre id="raw">Loading...</pre></div>
</div><script>
async function refresh(){
  const r = await fetch('/api/status'); const d = await r.json();
  document.getElementById('raw').textContent = JSON.stringify(d, null, 2);
  const t = d.telemetry || {}; const w = d.wallet || {};
  document.getElementById('cards').innerHTML = `
    <div class="card"><div class="k">Solana Slot (${t.network})</div><div class="v">${t.slot ?? '-'}</div></div>
    <div class="card"><div class="k">Priority Fee p50 / p90</div><div class="v">${t.priority_fee_p50_microlamports ?? 0} / ${t.priority_fee_p90_microlamports ?? 0} μL</div></div>
    <div class="card"><div class="k">Watched SOL Balance</div><div class="v">${w.sol ?? 0} SOL</div></div>
    <div class="card"><div class="k">Policy Audit Decisions</div><div class="v">${(d.recent_audits||[]).length}</div></div>`;
}
refresh(); setInterval(refresh, 10000);
</script></body></html>"""


def serve_dashboard(address: str, network: str = "mainnet", host: str = "127.0.0.1", port: int = 8787) -> None:
    rpc = SolanaRpc(network=network)
    engine = GuardrailEngine()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/status":
                payload = {
                    "telemetry": rpc.get_network_telemetry(),
                    "wallet": rpc.get_wallet_balances(address),
                    "policy": engine.get_policy("default-agent"),
                    "recent_audits": engine.recent_audits(15),
                }
                body = json.dumps(payload, indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                body = _DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"SolGuard dashboard listening on http://{host}:{port} (network={network}, address={address})")
    server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="SolGuard — Solana Agent Treasury & Guardrail CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Live Solana RPC telemetry + SOL/SPL balances")
    p_st.add_argument("--address", default="4Pq7k3vTr9zXMKuQg4nA17JoVaywwSa4p28HvDV3LcvG")
    p_st.add_argument("--network", choices=["mainnet", "devnet"], default="mainnet")

    p_chk = sub.add_parser("check-policy", help="Evaluate a proposed spend against agent guardrails")
    p_chk.add_argument("--agent", default="default-agent")
    p_chk.add_argument("--to", required=True)
    p_chk.add_argument("--sol", type=float, required=True)
    p_chk.add_argument("--priority-fee", type=int, default=10_000)

    p_srv = sub.add_parser("serve", help="Start local real-time dashboard")
    p_srv.add_argument("--address", default="4Pq7k3vTr9zXMKuQg4nA17JoVaywwSa4p28HvDV3LcvG")
    p_srv.add_argument("--network", choices=["mainnet", "devnet"], default="mainnet")
    p_srv.add_argument("--port", type=int, default=8787)

    args = parser.parse_args()
    if args.cmd == "status":
        rpc = SolanaRpc(args.network)
        out = {
            "telemetry": rpc.get_network_telemetry(),
            "wallet": rpc.get_wallet_balances(args.address),
        }
        print(json.dumps(out, indent=2))
    elif args.cmd == "check-policy":
        eng = GuardrailEngine()
        res = eng.evaluate_spend(args.agent, args.to, int(args.sol * LAMPORTS_PER_SOL), args.priority_fee)
        print(json.dumps(res, indent=2))
    elif args.cmd == "serve":
        serve_dashboard(args.address, args.network, port=args.port)


if __name__ == "__main__":
    main()
