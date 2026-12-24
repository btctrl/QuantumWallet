# QuantumVault — Post-Quantum HD Wallet (ML-DSA-65)

A local C++20 post-quantum Hierarchical Deterministic (HD) wallet with a modern browser interface for the **QXC Network**.

## Key Features
* **NIST Post-Quantum Cryptography:** Generates keys and signs transactions using **ML-DSA-65** (*CRYSTALS-Dilithium* via `liboqs`).
* **BIP-39 24-Word Seed Phrase:** Deterministic key derivation via **SHAKE-256** (`m/44'/9999'/index'`), supporting full wallet recovery and multiple derived accounts.
* **Single Account Key Export & Import:** Password-protected export and import of individual ML-DSA-65 accounts.
* **AES-256-GCM Encrypted Vault:** Protects the master seed and imported keys on disk using **PBKDF2-HMAC-SHA256** (100,000 iterations) and clears sensitive keys from RAM upon locking (`OQS_MEM_cleanse`).
* **Live RPC Node Integration:** Connects to local or remote `QuantumNode` instances (default port `19947`) to fetch real-time balances, nonces, block heights, and broadcast signed transactions.

## Building on Windows (MSYS2 UCRT64 / MinGW-w64)
```powershell
g++ -std=c++20 main.cpp -o QuantumWallet.exe -loqs -lcrypto -lws2_32
```

## Running
```powershell
.\QuantumWallet.exe
```
The wallet server starts on `http://127.0.0.1:8080` and opens your default browser automatically. Use the gear icon (`⚙️`) in the top header to configure your RPC node IP and port.

---

## Related Ecosystem Repositories
* **Blockchain Node & ASIC-Resistant Miner (QuantumNode):** [https://github.com/btctrl/QuantumNode](https://github.com/btctrl/QuantumNode) — C++20 P2P full node, BLAKE3 memory-hard miner, and embedded web block explorer.
