# fa26cnt5410 project - server.py

import hashlib
import json
import os
import socket
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from objects import Objects
import utils
import crypto

THREAD_POOL_SIZE = 10

SIGNUP_LOCK = threading.RLock()
OBJECT_LOCK = threading.Lock()
AUTH_LOCK = threading.Lock()


class ServerState:
    """Authoritative in-memory server state (outside attacker-writable object storage)."""

    def __init__(self, storage_root, server_signing_key=None):
        self.storage_root = storage_root
        os.makedirs(os.path.join(storage_root, "objects"), exist_ok=True)
        self.signup_lock = threading.RLock()
        self.object_lock = threading.Lock()
        self.auth_lock = threading.Lock()
        self.seen_authenticators = set()  # (public_key_bytes, nonce_bytes)
        self.committed_versions = {}      # object_id -> {"version": int, "digest": str, "owner_public_key_b64": str}
        if server_signing_key is None:
            server_signing_key = Ed25519PrivateKey.generate()
        self.signing_key = server_signing_key
        self.public_key = server_signing_key.public_key()


def _get_users(storage_root, signup_lock=SIGNUP_LOCK):
    registry_path = os.path.join(storage_root, "users.json")
    with signup_lock:
        users = utils.read_json(registry_path) if os.path.exists(registry_path) else {}
        if not isinstance(users, dict):
            raise ValueError("Invalid user registry")
        return users


def _create_ownership_index(owner, storage_root):
    list_id = Objects.new_id()
    data_path, sidecar_path = Objects.get_path(list_id, storage_root)
    os.makedirs(os.path.dirname(data_path), exist_ok=True)

    metadata = {
        "object_id": list_id,
        "created_at": int(time.time()),
        "kind": "ownership_index",
        "owner_public_key_b64": owner,
        "acl": {owner: ["info", "list"]},
    }

    created = []
    try:
        with open(data_path, "x", encoding="utf-8") as f:
            created.append(data_path)
            json.dump({"object_ids": []}, f)

        with open(sidecar_path, "x", encoding="utf-8") as f:
            created.append(sidecar_path)
            json.dump(metadata, f, indent=2)
    except Exception:
        for path in reversed(created):
            if os.path.exists(path):
                os.unlink(path)
        raise

    return list_id, created


def _has_permission(metadata, caller_b64, perm):
    perms = metadata.get("acl", {}).get(caller_b64, [])
    if perm not in perms:
        return False
    if caller_b64 == metadata.get("owner_public_key_b64"):
        return True
    exp = metadata.get("expirations", {}).get(caller_b64)
    if exp is not None and int(time.time()) > exp:
        return False
    return True


def _recipient_encryption_keys(metadata, storage_root, signup_lock):
    users = _get_users(storage_root, signup_lock)
    by_sign_pub = {
        rec["public_key_b64"]: rec.get("encryption_public_key_b64")
        for rec in users.values()
        if isinstance(rec, dict) and rec.get("public_key_b64")
    }
    keys = []
    for member_b64 in metadata.get("acl", {}):
        if _has_permission(metadata, member_b64, "read"):
            enc_b64 = by_sign_pub.get(member_b64)
            if enc_b64:
                keys.append(enc_b64)
    return keys


def handle_signup(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    signup_lock = state.signup_lock if state else SIGNUP_LOCK
    object_lock = state.object_lock if state else OBJECT_LOCK

    username = command.get("username")
    public_key_bytes = command.get("public_key")
    enc_public_key_bytes = command.get("encryption_public_key")

    if not isinstance(username, str) or not username.strip():
        return {"status": "error", "message": "Username must be non-empty"}

    if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
        return {"status": "error", "message": "Invalid signing public key"}

    if enc_public_key_bytes is not None and (
        not isinstance(enc_public_key_bytes, bytes) or len(enc_public_key_bytes) != 32
    ):
        return {"status": "error", "message": "Invalid encryption public key"}

    public_key_b64 = utils.bytes_to_b64(public_key_bytes)
    enc_public_key_b64 = (
        utils.bytes_to_b64(enc_public_key_bytes) if enc_public_key_bytes is not None else None
    )

    registry_path = os.path.join(storage_root, "users.json")
    with signup_lock:
        users = _get_users(storage_root, signup_lock)

        if username in users:
            record = users[username]
            if not isinstance(record, dict) or not Objects.is_valid_id(record.get("list_object_id")):
                raise ValueError("Invalid user registry entry")
            if record.get("public_key_b64") != public_key_b64:
                return {"status": "error", "message": "Username already registered"}
            list_id = record["list_object_id"]
        else:
            with object_lock:
                list_id, created = _create_ownership_index(public_key_b64, storage_root)
                users[username] = {
                    "public_key_b64": public_key_b64,
                    "encryption_public_key_b64": enc_public_key_b64,
                    "list_object_id": list_id,
                }
                try:
                    utils.write_json_atomic(registry_path, users)
                except Exception:
                    for path in reversed(created):
                        if os.path.exists(path):
                            os.unlink(path)
                    raise

    return {"status": "ok", "username": username, "list_object_id": list_id}


def handle_new(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    signup_lock = state.signup_lock if state else SIGNUP_LOCK
    object_lock = state.object_lock if state else OBJECT_LOCK
    committed_versions = state.committed_versions if state else {}

    owner = utils.bytes_to_b64(command["public_key"])
    users = _get_users(storage_root, signup_lock)
    user = next(
        (
            record
            for record in users.values()
            if isinstance(record, dict)
            and record.get("public_key_b64") == owner
            and record.get("list_object_id")
        ),
        None,
    )
    if user is None:
        return {"status": "error", "message": "Signup required"}

    with object_lock:
        object_id = Objects.new_id()
        data_path, sidecar_path = Objects.get_path(object_id, storage_root)
        if os.path.exists(data_path) or os.path.exists(sidecar_path):
            return {"status": "error", "message": "Object ID collision; retry"}

        os.makedirs(os.path.dirname(data_path), exist_ok=True)
        metadata = {
            "object_id": object_id,
            "created_at": int(time.time()),
            "owner_public_key_b64": owner,
            "acl": {owner: ["info", "read", "write", "share", "delete"]},
            "expirations": {},
        }

        created = []
        try:
            with open(data_path, "xb"):
                pass
            created.append(data_path)

            with open(sidecar_path, "x", encoding="utf-8") as f:
                created.append(sidecar_path)
                json.dump(metadata, f, indent=2)

            index_path, _ = Objects.get_path(user["list_object_id"], storage_root)
            index = utils.read_json(index_path)
            if not isinstance(index, dict) or not isinstance(index.get("object_ids"), list):
                raise ValueError("Invalid ownership index")
            index["object_ids"].append(object_id)
            utils.write_json_atomic(index_path, index)

            committed_versions[object_id] = {
                "version": 0,
                "digest": hashlib.sha256(b"").hexdigest(),
                "owner_public_key_b64": owner,
            }
        except Exception:
            for path in reversed(created):
                if os.path.exists(path):
                    os.unlink(path)
            committed_versions.pop(object_id, None)
            raise

    return {"status": "ok", "object_id": object_id}


def handle_list(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    object_lock = state.object_lock if state else OBJECT_LOCK
    object_id = command.get("object_id")
    if not Objects.is_valid_id(object_id):
        return {"status": "error", "message": "Invalid object ID"}

    caller = utils.bytes_to_b64(command["public_key"])
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)

    with object_lock:
        if not os.path.isfile(data_path) or not os.path.isfile(sidecar_path):
            return {"status": "error", "message": "Object not found"}
        metadata = utils.read_json(sidecar_path)
        if not _has_permission(metadata, caller, "list"):
            return {"status": "error", "message": "Permission denied"}
        index = utils.read_json(data_path)
        owned_ids = list(index.get("object_ids", []))

        shared_ids = []
        objects_dir = os.path.join(storage_root, "objects")
        if os.path.isdir(objects_dir):
            for root, _, files in os.walk(objects_dir):
                for fname in files:
                    if not fname.endswith(".json"):
                        continue
                    oid = fname[:-5]
                    if oid == object_id or oid in owned_ids:
                        continue
                    meta = utils.read_json(os.path.join(root, fname))
                    if meta.get("kind") == "ownership_index":
                        continue
                    if _has_permission(meta, caller, "read"):
                        shared_ids.append(oid)

    return {"status": "ok", "object_ids": owned_ids, "shared_object_ids": shared_ids}


def handle_info(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    signup_lock = state.signup_lock if state else SIGNUP_LOCK
    object_lock = state.object_lock if state else OBJECT_LOCK
    committed_versions = state.committed_versions if state else {}

    object_id = command.get("object_id")
    if not Objects.is_valid_id(object_id):
        return {"status": "error", "message": "Invalid object ID"}

    caller = utils.bytes_to_b64(command["public_key"])
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)

    with object_lock:
        if not os.path.isfile(data_path) or not os.path.isfile(sidecar_path):
            return {"status": "error", "message": "Object not found"}

        metadata = utils.read_json(sidecar_path)
        if not _has_permission(metadata, caller, "info"):
            return {"status": "error", "message": "Invalid object ID"}

        committed = committed_versions.get(object_id, {"version": 0, "digest": ""})
        recipient_keys = _recipient_encryption_keys(metadata, storage_root, signup_lock)
        info = {
            "object_id": object_id,
            "created_at": metadata["created_at"],
            "size_bytes": os.path.getsize(data_path),
            "permissions": metadata.get("acl", {}).get(caller, []),
            "owner_public_key": metadata.get("owner_public_key_b64"),
            "committed_version": committed["version"],
            "committed_digest": committed["digest"],
            "recipient_encryption_keys": recipient_keys,
        }

    return {"status": "ok", "info": info}


def handle_write(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    object_lock = state.object_lock if state else OBJECT_LOCK
    committed_versions = state.committed_versions if state else {}

    object_id = command.get("object_id")
    if not Objects.is_valid_id(object_id):
        return {"status": "error", "message": "Invalid object ID"}

    package = command.get("package")
    expected_prev = command.get("expected_prev_version", 0)
    if not isinstance(package, dict) or type(expected_prev) is not int or expected_prev < 0:
        return {"status": "error", "message": "Invalid write payload"}

    caller = utils.bytes_to_b64(command["public_key"])
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)

    with object_lock:
        if not os.path.isfile(data_path) or not os.path.isfile(sidecar_path):
            return {"status": "error", "message": "Object not found"}

        metadata = utils.read_json(sidecar_path)
        if not _has_permission(metadata, caller, "write"):
            return {"status": "error", "message": "Permission denied (write)"}

        committed = committed_versions.get(object_id)
        current_version = committed["version"] if committed else 0
        if current_version != expected_prev:
            return {
                "status": "error",
                "message": f"Version conflict: server has v{current_version}, client expected v{expected_prev}",
            }

        new_version = current_version + 1
        if package.get("version") != new_version:
            return {
                "status": "error",
                "message": f"Package version {package.get('version')} != expected {new_version}",
            }
        if package.get("writer_public_key") != command["public_key"]:
            return {"status": "error", "message": "Writer identity mismatch"}

        pkg_bytes = utils.serialize_command(package).encode("utf-8")
        utils.write_bytes_atomic(data_path, pkg_bytes)
        pkg_digest = hashlib.sha256(pkg_bytes).hexdigest()

        committed_versions[object_id] = {
            "version": new_version,
            "digest": pkg_digest,
            "owner_public_key_b64": metadata["owner_public_key_b64"],
        }

    return {"status": "ok", "version": new_version, "digest": pkg_digest}


def handle_read(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    object_lock = state.object_lock if state else OBJECT_LOCK
    committed_versions = state.committed_versions if state else {}

    object_id = command.get("object_id")
    if not Objects.is_valid_id(object_id):
        return {"status": "error", "message": "Invalid object ID"}

    caller = utils.bytes_to_b64(command["public_key"])
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)

    with object_lock:
        if not os.path.isfile(data_path) or not os.path.isfile(sidecar_path):
            return {"status": "error", "message": "Object not found"}

        metadata = utils.read_json(sidecar_path)
        if not _has_permission(metadata, caller, "read"):
            return {"status": "error", "message": "Permission denied (read)"}

        committed = committed_versions.get(object_id)
        if committed is None or committed["version"] == 0:
            return {"status": "error", "message": "Object has no committed data"}

        pkg_bytes = Objects.get_data(data_path)

    return {
        "status": "ok",
        "package_bytes": pkg_bytes,
        "committed_version": committed["version"],
        "committed_digest": committed["digest"],
        "owner_public_key": metadata["owner_public_key_b64"],
        "acl": metadata["acl"],
    }


def handle_share(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    signup_lock = state.signup_lock if state else SIGNUP_LOCK
    object_lock = state.object_lock if state else OBJECT_LOCK

    object_id = command.get("object_id")
    target_key = command.get("user_publickey")
    access_rights = command.get("access_rights")
    expiration = command.get("expiration")

    if not Objects.is_valid_id(object_id):
        return {"status": "error", "message": "Invalid object ID"}
    if access_rights not in ("read", "write", "revoke"):
        return {"status": "error", "message": "access_rights must be 'read', 'write', or 'revoke'"}

    # Normalize target public key (accept base64 or hex)
    target_b64 = None
    if isinstance(target_key, str):
        try:
            raw = utils.b64_to_bytes(target_key)
            if len(raw) == 32:
                target_b64 = utils.bytes_to_b64(raw)
        except Exception:
            try:
                raw = bytes.fromhex(target_key)
                if len(raw) == 32:
                    target_b64 = utils.bytes_to_b64(raw)
            except ValueError:
                pass
    if target_b64 is None:
        return {"status": "error", "message": "Invalid target user public key"}

    exp_ts = None
    if access_rights != "revoke" and expiration not in ("never", "0", None):
        try:
            exp_ts = int(expiration)
            if exp_ts <= 0:
                return {"status": "error", "message": "Invalid expiration timestamp"}
        except (TypeError, ValueError):
            return {"status": "error", "message": "Invalid expiration timestamp"}

    users = _get_users(storage_root, signup_lock)
    if not any(
        isinstance(r, dict) and r.get("public_key_b64") == target_b64 for r in users.values()
    ):
        return {"status": "error", "message": "Target user not registered"}

    caller = utils.bytes_to_b64(command["public_key"])
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)

    with object_lock:
        if not os.path.isfile(data_path) or not os.path.isfile(sidecar_path):
            return {"status": "error", "message": "Object not found"}

        metadata = utils.read_json(sidecar_path)
        if not _has_permission(metadata, caller, "share"):
            return {"status": "error", "message": "Only the owner can share"}
        if target_b64 == metadata.get("owner_public_key_b64"):
            return {"status": "error", "message": "Cannot modify owner permissions"}

        acl = metadata.setdefault("acl", {})
        expirations = metadata.setdefault("expirations", {})
        if access_rights == "revoke":
            acl.pop(target_b64, None)
            expirations.pop(target_b64, None)
        elif access_rights == "read":
            acl[target_b64] = ["info", "read"]
            if exp_ts is not None:
                expirations[target_b64] = exp_ts
            else:
                expirations.pop(target_b64, None)
        elif access_rights == "write":
            acl[target_b64] = ["info", "read", "write"]
            if exp_ts is not None:
                expirations[target_b64] = exp_ts
            else:
                expirations.pop(target_b64, None)

        utils.write_json_atomic(sidecar_path, metadata)

    return {"status": "ok", "object_id": object_id, "access_rights": access_rights}


def handle_delete(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    signup_lock = state.signup_lock if state else SIGNUP_LOCK
    object_lock = state.object_lock if state else OBJECT_LOCK
    committed_versions = state.committed_versions if state else {}

    object_id = command.get("object_id")
    if not Objects.is_valid_id(object_id):
        return {"status": "error", "message": "Invalid object ID"}

    caller = utils.bytes_to_b64(command["public_key"])
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)
    users = _get_users(storage_root, signup_lock)

    with object_lock:
        if not os.path.isfile(data_path) or not os.path.isfile(sidecar_path):
            return {"status": "error", "message": "Object not found"}

        metadata = utils.read_json(sidecar_path)
        if not _has_permission(metadata, caller, "delete"):
            return {"status": "error", "message": "Only the owner can delete"}

        if os.path.exists(data_path):
            os.unlink(data_path)
        if os.path.exists(sidecar_path):
            os.unlink(sidecar_path)
        committed_versions.pop(object_id, None)

        user = next(
            (r for r in users.values() if isinstance(r, dict) and r.get("public_key_b64") == caller),
            None,
        )
        if user and user.get("list_object_id"):
            index_path, _ = Objects.get_path(user["list_object_id"], storage_root)
            if os.path.exists(index_path):
                index = utils.read_json(index_path)
                if isinstance(index.get("object_ids"), list) and object_id in index["object_ids"]:
                    index["object_ids"].remove(object_id)
                    utils.write_json_atomic(index_path, index)

    return {"status": "ok", "object_id": object_id}


def handle_get_version(command, storage_root, state=None):
    assert isinstance(command, dict), "Command must be dictionary"
    object_lock = state.object_lock if state else OBJECT_LOCK
    committed_versions = state.committed_versions if state else {}

    object_id = command.get("object_id")
    if not Objects.is_valid_id(object_id):
        return {"status": "error", "message": "Invalid object ID"}

    caller = utils.bytes_to_b64(command["public_key"])
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)

    with object_lock:
        if not os.path.isfile(data_path) or not os.path.isfile(sidecar_path):
            return {"status": "error", "message": "Object not found"}
        metadata = utils.read_json(sidecar_path)
        if not _has_permission(metadata, caller, "read"):
            return {"status": "error", "message": "Permission denied"}
        committed = committed_versions.get(object_id, {"version": 0, "digest": ""})

    return {
        "status": "ok",
        "version": committed["version"],
        "digest": committed["digest"],
    }


def decode_and_verify_command(data, state=None):
    command = utils.deserialize_command(data.decode("utf-8"))

    authenticator = command.get("authenticator")
    if not isinstance(authenticator, dict):
        raise ValueError("Missing or invalid authenticator")

    del command["authenticator"]

    public_key_bytes = command.get("public_key")
    if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
        raise ValueError("Invalid public key")

    command_bytes = utils.serialize_command(command).encode("utf-8")
    command_hash = hashlib.sha256(command_bytes).digest()
    public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)

    if not crypto.verify_authenticator(command_hash, authenticator, public_key):
        raise ValueError("Invalid authenticator")

    # Replay protection: reject any (public_key, nonce) pair already seen
    auth_lock = state.auth_lock if state else AUTH_LOCK
    seen = state.seen_authenticators if state else _DEFAULT_SEEN_AUTHENTICATORS
    replay_key = (public_key_bytes, authenticator["nonce"])
    with auth_lock:
        if replay_key in seen:
            raise ValueError("Replay detected: duplicate request nonce")
        seen.add(replay_key)

    command["authenticator"] = authenticator
    return command


_DEFAULT_SEEN_AUTHENTICATORS = set()


def handle_client(conn, addr, storage_root, state=None):
    """Handle a single client TCP connection."""
    assert conn is not None, "Connection must not be None"
    assert addr is not None, "Address must not be None"
    assert isinstance(storage_root, str) and len(storage_root) > 0, "Storage root must be non-empty string"

    handlers = {
        "signup": handle_signup,
        "new": handle_new,
        "list": handle_list,
        "info": handle_info,
        "read": handle_read,
        "write": handle_write,
        "share": handle_share,
        "delete": handle_delete,
        "get_version": handle_get_version,
    }

    try:
        while True:
            data = utils.recv_message(conn)
            if data is None:
                break

            req_authenticator = None
            try:
                command = decode_and_verify_command(data, state=state)
                req_authenticator = command.get("authenticator")
                cmd_type = command.get("cmd")
                handler = handlers.get(cmd_type)
                if handler is None:
                    response = {"status": "error", "message": "Unknown command"}
                else:
                    response = handler(command, storage_root, state=state)
            except Exception as e:
                response = {"status": "error", "message": f"Invalid command: {str(e)}"}

            if state is not None:
                envelope = crypto.sign_response(response, req_authenticator, state.signing_key)
            else:
                envelope = response

            response_bytes = utils.serialize_command(envelope).encode("utf-8")
            utils.send_message(conn, response_bytes)

    except Exception as e:
        print(f"Error handling client {addr}: {e}")
    finally:
        conn.close()


def main(config_path):
    """Main server entry point."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    assert os.path.exists(config_path), f"Config file not found: {config_path}"
    config = utils.read_json(config_path)
    storage_root = config["storage_root"]
    bind_ip = config["bind_ip"]
    port = config["port"]

    state = ServerState(storage_root)
    print(f"Server Ed25519 public key (b64): {utils.bytes_to_b64(state.public_key.public_bytes_raw())}")

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((bind_ip, port))
    server_socket.listen(5)
    print(f"Server listening on {bind_ip}:{port}")

    active_threads = []
    try:
        while True:
            conn, addr = server_socket.accept()
            active_threads = [t for t in active_threads if t.is_alive()]
            if len(active_threads) >= THREAD_POOL_SIZE:
                active_threads[0].join()
                active_threads = active_threads[1:]
            client_thread = threading.Thread(
                target=handle_client,
                args=(conn, addr, storage_root, state),
                daemon=True,
            )
            client_thread.start()
            active_threads.append(client_thread)
    except KeyboardInterrupt:
        print("Shutting down server...")
    finally:
        server_socket.close()


if __name__ == "__main__":
    import sys
    assert len(sys.argv) == 2, "Usage: python server.py <config_file>"
    main(sys.argv[1])
