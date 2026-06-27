# Hermes URA

A thin, capability‑based microkernel shim for the browser, built on the [Uracil](https://github.com/adeno/uracil) runtime. Hermes URA boots a minimal secure environment inside a Web Worker and exposes a low‑level API for encrypted storage, keychain management, and signed‑code loading.

**License:** MIT  
**Language:** C11 → WASM (Emscripten)  
**Distribution:** Self‑extracting `.ura` binary (auditable independently)

## How It Works

```
Browser Main Thread                  Web Worker
┌──────────────────┐               ┌──────────────────────────────┐
│  Kairos Dashboard │  postMessage  │  hermes_ura.worker.js        │
│  hermesClient.ts  │◄─────────────►│                              │
│                   │               │  ┌────────────────────────┐ │
│  - init(jwt)      │               │  │  HermesUraModule (WASM) │ │
│  - saveEvent()    │               │  │                        │ │
│  - getEvents()    │               │  │  IndexedDB ← platform  │ │
│  - checkOta()     │               │  │  WebCrypto ← bridge    │ │
│  - rollback()     │               │  │  fetch()   ← bridge    │ │
└──────────────────┘               │  └────────────────────────┘ │
                                    └──────────────────────────────┘
```

Hermes URA is the **open‑source foundation**. It provides the sandbox, the platform layer, and the system‑call surface. A separate, encrypted service bundle (hermes‑enclave) runs *inside* this sandbox to provide higher‑level features (CAuth keychain, OTA updates, SSO bridging).

## Architecture

| Module | File | Role |
|--------|------|------|
| **Platform backend** | `platform_wasm.c` | Real browser API bridge: IndexedDB for filesystem, Web Crypto for encryption, `fetch()` for network |
| **JS bridge** | `wasm_bridge.c` / `wasm_bridge.h` | `EM_ASYNC_JS` macros that suspend/resume C code across async JS calls (Emscripten Asyncify) |
| **Enclave API** | `enclave_api.c` / `enclave_api.h` | System‑call surface: JWT parsing, key derivation, encrypt/decrypt, HMAC, OTA verification, event CRUD |
| **Build** | `CMakeLists.txt` / `build.sh` | WASM compilation with Emscripten, targeting web + Worker environments |

### Platform Abstraction

All platform operations go through the shared bridge, which routes to real browser APIs:

| C function | Browser API used |
|------------|-----------------|
| `ur_platform_read_file()` | IndexedDB `store.get(key)` |
| `ur_platform_write_file()` | IndexedDB `store.put(data, key)` |
| `ur_platform_network_request()` | `fetch(url, opts)` |
| `ur_platform_random_bytes()` | `crypto.getRandomValues()` |
| `js_crypto_encrypt()` | `crypto.subtle.encrypt(AES-GCM)` |
| `js_crypto_hkdf_derive()` | `crypto.subtle.deriveKey(HKDF)` |
| `js_crypto_hmac_sign()` | `crypto.subtle.sign(HMAC-SHA256)` |

### Crypto Pipeline

All sensitive operations route through `Web Crypto API` — no C‑side crypto libraries. Data crosses the C↔JS boundary as base64:

```
C code                         JS (Web Crypto)
──────                         ───────────────
base64_encode(key, pt)  ───►  crypto.subtle.encrypt(AES-GCM)
base64_decode(result)   ◄───  returns base64(iv || ciphertext)
```

## API Reference

All functions are exported from the WASM module and callable via `Module.ccall()`.

### Lifecycle

| Function | Signature | Description |
|----------|-----------|-------------|
| `hermes_enclave_init` | `(jwt: string, uid: string) → ur_status` | Parse JWT, derive enc+HMAC keys, open IndexedDB |
| `hermes_enclave_is_ready` | `() → bool` | Check if enclave is initialized |
| `hermes_enclave_sign_out` | `() → void` | Clear in‑memory keys |
| `hermes_enclave_reset` | `() → void` | Nuclear reset — clear all IndexedDB data |

### Keychain

| Function | Signature | Description |
|----------|-----------|-------------|
| `hermes_parse_jwt` | `(jwt: string) → (session_id, session_key)` | Extract `jti`/`sub` from JWT payload |
| `hermes_derive_key` | `(secret, salt, context) → key[32]` | HKDF‑SHA256 key derivation |
| `hermes_random_bytes` | `(buf, len) → void` | Fill buffer with CSPRNG bytes |

### Encryption

| Function | Signature | Description |
|----------|-----------|-------------|
| `hermes_encrypt_data` | `(key[32], plaintext, len) → (ciphertext_b64, len)` | AES‑256‑GCM encrypt with random IV |
| `hermes_decrypt_data` | `(key[32], ciphertext_b64, len) → (plaintext_b64, len)` | AES‑256‑GCM decrypt, verify auth tag |

### Signing

| Function | Signature | Description |
|----------|-----------|-------------|
| `hermes_hmac_sign` | `(key[32], msg, len) → (sig, len)` | HMAC‑SHA256 sign |
| `hermes_hmac_verify` | `(key[32], msg, len, sig, len) → bool` | HMAC‑SHA256 verify |
| `hermes_sha256` | `(data, len) → hash[32]` | SHA‑256 digest |

### OTA (Over‑the‑Air Updates)

| Function | Signature | Description |
|----------|-----------|-------------|
| `hermes_ota_verify_package` | `(hmac_key[32], pkg_json) → bool` | Verify HMAC signature on an OTA package |
| `hermes_ota_decrypt_payload` | `(enc_key[32], pkg_json) → (payload, len)` | Decrypt and hash‑check OTA payload |
| `hermes_enclave_check_ota` | `(pkg_json) → result_json` | Full verify + decrypt + apply cycle |
| `hermes_enclave_rollback` | `(segment: "bridge"\|"ux") → result_json` | Restore previous patch state |
| `hermes_enclave_get_ota_status` | `() → status_json` | Current OTA patch state |
| `hermes_enclave_force_ab` | `(selection: "A"\|"B") → void` | Override A/B test coin‑flip |

### Event CRUD

| Function | Signature | Description |
|----------|-----------|-------------|
| `hermes_enclave_save_event` | `(event_json) → stored_json` | Encrypt event, store in IndexedDB |
| `hermes_enclave_get_events` | `() → events_json` | Decrypt all events from IndexedDB |
| `hermes_enclave_delete_event` | `(event_id) → ur_status` | Remove event by ID |
| `hermes_enclave_get_event_count` | `() → count` | Number of stored events |

## Building

### Prerequisites

- [Emscripten](https://emscripten.org/) 3.1+ (`emsdk` installed and activated)
- CMake 3.20+
- A C11 compiler (for native test builds)

### Build

```bash
cd hermes/ura
bash build.sh
```

This runs `emcmake cmake` → `emmake make`, producing:

```
hermes/ura/build/hermes_ura.js     # Emscripten JS loader (MODULARIZE)
hermes/ura/build/hermes_ura.wasm   # WASM binary (~200 KB with ASYNCIFY)
```

Output is also copied to `agora/frontend/public/wasm/` for the Kairos dashboard.

### Flags

| Flag | Purpose |
|------|---------|
| `-sASYNCIFY=1` | Enables synchronous‑style C code across async JS calls (required for IndexedDB/fetch) |
| `-sMODULARIZE=1` | Wraps WASM in a factory function: `HermesUraModule()` |
| `-sENVIRONMENT=web,worker` | Supports both main thread and Web Worker |
| `-sALLOW_MEMORY_GROWTH=1` | WASM heap grows on demand |
| `-sINITIAL_MEMORY=64MB` | Starting heap (grows to 256 MB max) |

### Native Test Build (no WASM)

```bash
cd hermes/enclave/tests
gcc -I../../ura -I../../../uracil/include test_enclave.c -o test_enclave
./test_enclave
```

## Key Hierarchy

```
JWT Token (from Kairos login)
  │
  ├─ parse_jwt() → session_id = jti || sub
  │  session_key = "{full_jwt}:{session_id}"
  │
  ├─ HKDF-SHA256(session_key, random_salt, "hermes-event-encryption-v1")
  │  └─ enc_key [32 bytes] — AES-256-GCM
  │
  └─ HKDF-SHA256(session_key, random_salt, "hermes-sync-hmac-v1")
     └─ hmac_key [32 bytes] — HMAC-SHA256
```

## IndexedDB Schema

Hermes URA creates one database (`hermes_db`) with five object stores:

| Store | Key | Value | Purpose |
|-------|-----|-------|---------|
| `hermes_fs` | file path (string) | file contents (string) | Platform filesystem layer |
| `hermes_events` | `event_id` (keyPath) | `{event_id, encrypted, timestamp}` | Encrypted event storage |
| `hermes_metadata` | arbitrary key | JSON string | Enclave metadata, salt, A/B state |
| `hermes_keys` | key name | base64-encoded key bytes | enc_key, hmac_key |
| `hermes_ota` | patch name | patch payload | Current OTA patch + rollback state |

## OTA Package Format

Patches are delivered as signed, encrypted JSON:

```json
{
  "metadata": {
    "version": "1.0.0",
    "timestamp": 1719446400,
    "patch_type": "std",
    "description": "Bug fix for bridge"
  },
  "encrypted_payload": "<base64 AES-256-GCM ciphertext>",
  "payload_hash": "<SHA-256 hex of decrypted payload>",
  "signature": "<base64 HMAC-SHA256 over metadata|payload_hash>",
  "target_segment": "bridge"
}
```

**Patch types:** `ab` (A/B test), `sec` (security, no rollback), `std` (standard), `ui` (UX only), `bridge` (enclave binary).

**Target segments:** `bridge` (WASM/worker code), `ux` (CSS/JS/config).

## Security Model

1. **Keys never leave the enclave.** `enc_key` and `hmac_key` are derived client‑side via HKDF and stored in IndexedDB. They are never sent over the network.
2. **All event data is encrypted at rest.** AES‑256‑GCM with random 96‑bit IV per encryption. Authentication tag (128‑bit) prevents tampering.
3. **OTA patches are verified before application.** HMAC‑SHA256 signature check → AES‑GCM decrypt → SHA‑256 hash verification. Signature mismatch, decrypt failure, or hash mismatch all abort.
4. **Permissions enforced by Uracil.** The WASM module declares `storage.indexeddb`, `crypto.subtle`, and `network.fetch` as required permissions. The browser enforces these at the API level (same‑origin policy, CSP).

## License

MIT — see [LICENSE](../../LICENSE) for details. Hermes URA is free to use, modify, and distribute. The companion hermes‑enclave service bundle is licensed separately under a proprietary agreement.
