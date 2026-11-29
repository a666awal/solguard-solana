# SolGuard — Local-First Solana Autonomous Agent Treasury & Guardrail Engine

Zero-bloat Python runtime providing AES-256-GCM encrypted Ed25519 Solana keypair storage, live Solana Mainnet/Devnet RPC telemetry, programmable SQLite spending guardrails (per-tx cap, rolling 24h cap, priority-fee ceiling, recipient allowlist, circuit breaker), and a local real-time dashboard.

## Quickstart

```powershell
# Run full automated test suite (crypto + 6 guardrail policies + live Solana Mainnet RPC)
python test_solguard.py

# Check live Solana Mainnet slot, priority fees, and SOL/SPL balances
python solguard.py status --address 4Pq7k3vTr9zXMKuQg4nA17JoVaywwSa4p28HvDV3LcvG

# Test spending policy evaluation
python solguard.py check-policy --to 4Pq7k3vTr9zXMKuQg4nA17JoVaywwSa4p28HvDV3LcvG --sol 0.1
python solguard.py check-policy --to 4Pq7k3vTr9zXMKuQg4nA17JoVaywwSa4p28HvDV3LcvG --sol 0.9

# Launch real-time web dashboard at http://127.0.0.1:8787
python solguard.py serve --port 8787
```
