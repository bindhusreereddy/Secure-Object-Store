# CNT 5410 Secure Object Store

Option 1. Bindhu Sree Reddy Alla (point of contact) and Parvathi Nalla.

## Run and verify

Use Python 3.12 or newer. From the extracted submission directory:

```powershell
Set-Location code
python -m pip install -r requirements.txt
python -B -m unittest discover -v
```

The saved Windows run in `test-results.txt` passed all 18 end-to-end TCP tests.

### Codebase structure (built on the Canvas project skeleton)

- `code/crypto.py` — PBKDF2 + HKDF key derivation (Ed25519 signing + X25519 encryption), AES-256-GCM `sign_encrypt` / `decrypt_verify` with versioned AAD, X25519 ECDH `wrap_cek` / `unwrap_cek`, timestamped request authenticators, and server response signing/verification
- `code/utils.py` — length-prefixed TCP framing (`send_message` / `recv_message`), deterministic `_b64` command serialization, and atomic JSON/bytes file writes
- `code/objects.py` — `Objects` storage helper (`objects/<2hex>/<32hex>` + `.json` sidecar)
- `code/server.py` — multi-threaded TCP server (`signup`, `new`, `list`, `info`, `read`, `write`, `share`, `delete`, `get_version`), replay protection via `(public_key, nonce)` tracking, ACL + expiration enforcement, optimistic concurrency, and in-memory committed version/digest records
- `code/client.py` — CLI and client API (`cmd_signup`, `cmd_new`, `cmd_list`, `cmd_info`, `cmd_read`, `cmd_write`, `cmd_share`, `cmd_delete`, `cmd_get_version`) with pinned server key verification and local trusted version history
- `code/test_secure_object_store.py` — 18 end-to-end TCP unit and security tests

## Scope

This is a loopback TCP prototype (`127.0.0.1`). Server public-key pinning requires trusted initial setup. Replay tracking, server signing keys, and committed version records remain in memory during a server run. Restart recovery, TLS transport, key rotation on revocation, and protection against a fully malicious server are outside the tested scope.

## Submission contents

- `report.pdf` and `report.tex` — final report and LaTeX source
- `presentation.pptx` and `presentation.pdf` — seven matching slides
- `presentation-script.md` — two presenters, slide 6 terminal demo, ~6.5 minutes
- `code/` and `test-results.txt` — completed skeleton implementation, TCP test suite, and saved run
- `expanded-threat-model.pdf` — original annotated team threat model
