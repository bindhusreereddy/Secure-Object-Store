# fa26cnt5410 project - client.py

import getpass
import hashlib
import os
import secrets
import socket
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

import crypto
import utils


def load_config(config_path):
    """Load client configuration."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    if os.path.exists(config_path):
        return utils.read_json(config_path)
    return {}


def save_config(config_path, config):
    """Save client configuration."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    assert isinstance(config, dict), "Config must be dictionary"
    utils.write_json(config_path, config)


def get_keypair_from_config(config):
    """Derive Ed25519 signing key and X25519 encryption key from config."""
    assert isinstance(config, dict), "Config must be dictionary"

    username = config.get("username")
    if not username:
        username = input("Enter username: ")
        assert isinstance(username, str) and len(username) > 0, "Username must be non-empty string"
        config["username"] = username

    password = config.get("password")
    if not password:
        password = getpass.getpass("Enter password: ")
        assert password, "Password must be non-empty string"

    salt = config.get("salt")
    if not salt:
        salt = utils.bytes_to_b64(secrets.token_bytes(16))
        config["salt"] = salt
    else:
        assert isinstance(salt, str), "Salt must be string if present"

    return crypto.get_keypair(username, password, salt)


def _pinned_server_key(config):
    if not isinstance(config, dict):
        return None
    b64 = config.get("server_public_key_b64")
    if not b64:
        return None
    return Ed25519PublicKey.from_public_bytes(utils.b64_to_bytes(b64))


def send_command(sock, command_dict, signing_key, server_public_key=None):
    """
    Send a command dictionary as JSON and receive/verify the server response.
    Commands always include a fresh authenticator (produced using signing_key).
    """
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(command_dict, dict), "Command must be dictionary"

    cmd = dict(command_dict)
    cmd.pop("authenticator", None)

    public_key_bytes = signing_key.public_key().public_bytes_raw()
    cmd["public_key"] = public_key_bytes

    command_bytes = utils.serialize_command(cmd).encode("utf-8")
    command_hash_bytes = hashlib.sha256(command_bytes).digest()
    authenticator = crypto.create_authenticator(command_hash_bytes, signing_key)
    cmd["authenticator"] = authenticator

    serialized_bytes = utils.serialize_command(cmd).encode("utf-8")
    try:
        utils.send_message(sock, serialized_bytes)
        response_data = utils.recv_message(sock)
        if response_data is None:
            raise ConnectionError("Server closed without a response")
        envelope = utils.deserialize_command(response_data.decode("utf-8"))
        if server_public_key is not None:
            response, err = crypto.verify_response(envelope, authenticator, server_public_key)
            if response is None:
                return {"status": "error", "message": err}
            return response
        if "response" in envelope and isinstance(envelope["response"], dict):
            return envelope["response"]
        return envelope
    except Exception as e:
        return {"status": "error", "message": f"Communication error: {str(e)}"}


def cmd_signup(sock, config, signing_key, encryption_key=None):
    """Send signup command - server records signing and encryption public keys."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(config, dict), "Config must be dictionary"

    command = {"cmd": "signup", "username": config["username"]}
    if encryption_key is not None:
        command["encryption_public_key"] = encryption_key.public_key().public_bytes_raw()

    response = send_command(sock, command, signing_key, _pinned_server_key(config))
    if response.get("status") == "ok":
        config["list_object_id"] = response["list_object_id"]
    return response


def cmd_new(sock, config, signing_key):
    """Create a new empty object and initialize its local trusted version at 0."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(config, dict), "Config must be dictionary"

    command = {"cmd": "new"}
    response = send_command(sock, command, signing_key, _pinned_server_key(config))
    if response.get("status") == "ok":
        trusted = config.setdefault("trusted_versions", {})
        trusted[response["object_id"]] = {"version": 0, "digest": hashlib.sha256(b"").hexdigest()}
    return response


def cmd_list(sock, config, signing_key):
    """Retrieve owned and shared object IDs from the server."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(config, dict), "Config must be dictionary"

    list_object_id = config.get("list_object_id")
    if not list_object_id:
        return {"status": "error", "message": "No list object ID; signup first"}

    command = {"cmd": "list", "object_id": list_object_id}
    return send_command(sock, command, signing_key, _pinned_server_key(config))


def cmd_info(sock, object_id, signing_key, config=None):
    """Retrieve object metadata and committed version info."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(object_id, str) and len(object_id) > 0, "Object ID must be non-empty string"
    command = {"cmd": "info", "object_id": object_id}
    return send_command(sock, command, signing_key, _pinned_server_key(config))


def cmd_read(sock, object_id, signing_key, encryption_key=None, config=None):
    """Download, verify commitment & rollback history, unwrap CEK, and decrypt object."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(object_id, str) and len(object_id) > 0, "Object ID must be non-empty string"

    command = {"cmd": "read", "object_id": object_id}
    response = send_command(sock, command, signing_key, _pinned_server_key(config))
    if response.get("status") != "ok":
        return response

    if encryption_key is None:
        return {"status": "error", "message": "Missing encryption key"}

    pkg_bytes = response.get("package_bytes")
    if not isinstance(pkg_bytes, bytes):
        return {"status": "error", "message": "Malformed package bytes"}

    server_version = response.get("committed_version")
    server_digest = response.get("committed_digest")
    pkg_digest = hashlib.sha256(pkg_bytes).hexdigest()

    try:
        package = utils.deserialize_command(pkg_bytes.decode("utf-8"))
    except Exception:
        return {"status": "error", "message": "Malformed object package"}

    pkg_version = package.get("version")
    if pkg_version != server_version or pkg_digest != server_digest:
        return {
            "status": "error",
            "message": "Package digest does not match server committed digest (possible storage rollback/tampering)",
        }

    # Local trusted version check (catches stale server commitments too)
    trusted = config.setdefault("trusted_versions", {}) if isinstance(config, dict) else {}
    local_rec = trusted.get(object_id)
    if local_rec is not None:
        if server_version < local_rec["version"]:
            return {
                "status": "error",
                "message": f"Rollback detected: server version {server_version} < local trusted version {local_rec['version']}",
            }
        if server_version == local_rec["version"] and pkg_digest != local_rec["digest"]:
            return {
                "status": "error",
                "message": f"Rollback detected: digest mismatch for v{server_version}",
            }

    writer_pub_bytes = package.get("writer_public_key")
    if not isinstance(writer_pub_bytes, bytes) or len(writer_pub_bytes) != 32:
        return {"status": "error", "message": "Invalid writer public key"}

    writer_b64 = utils.bytes_to_b64(writer_pub_bytes)
    acl = response.get("acl", {})
    if "write" not in acl.get(writer_b64, []) and writer_b64 != response.get("owner_public_key"):
        return {"status": "error", "message": "Unauthorized package writer"}

    aad = crypto.object_aad(object_id, pkg_version)
    cek, err = crypto.unwrap_cek(aad, package.get("headers", []), encryption_key)
    if cek is None:
        return {"status": "error", "message": f"CEK unwrap failed: {err}"}

    writer_pub = Ed25519PublicKey.from_public_bytes(writer_pub_bytes)
    plaintext, err = crypto.decrypt_verify(aad, package.get("ciphertext", b""), cek, writer_pub)
    if plaintext is None:
        return {"status": "error", "message": f"Decryption/verification failed: {err}"}

    if isinstance(config, dict):
        trusted[object_id] = {"version": server_version, "digest": pkg_digest}

    return {
        "status": "ok",
        "data": plaintext,
        "version": server_version,
        "digest": pkg_digest,
    }


def cmd_write(sock, object_id, data, signing_key, encryption_key=None, config=None):
    """Encrypt, sign, wrap CEK for authorized recipients, and upload a new object version."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(object_id, str) and len(object_id) > 0, "Object ID must be non-empty string"
    assert isinstance(data, (str, bytes)), "Data must be str or bytes"

    data_bytes = data.encode("utf-8") if isinstance(data, str) else data
    info_resp = cmd_info(sock, object_id, signing_key, config=config)
    if info_resp.get("status") != "ok":
        return info_resp

    info = info_resp["info"]
    trusted = config.setdefault("trusted_versions", {}) if isinstance(config, dict) else {}
    local_rec = trusted.get(object_id)
    expected_prev = local_rec["version"] if local_rec is not None else info["committed_version"]
    new_version = expected_prev + 1

    recipient_keys = [
        X25519PublicKey.from_public_bytes(utils.b64_to_bytes(b64))
        for b64 in info.get("recipient_encryption_keys", [])
    ]
    if not recipient_keys and encryption_key is not None:
        recipient_keys = [encryption_key.public_key()]

    aad = crypto.object_aad(object_id, new_version)
    ciphertext, cek = crypto.sign_encrypt(aad, data_bytes, signing_key)
    headers = crypto.wrap_cek(aad, cek, recipient_keys)

    package = {
        "version": new_version,
        "writer_public_key": signing_key.public_key().public_bytes_raw(),
        "ciphertext": ciphertext,
        "headers": headers,
    }

    command = {
        "cmd": "write",
        "object_id": object_id,
        "expected_prev_version": expected_prev,
        "package": package,
    }
    response = send_command(sock, command, signing_key, _pinned_server_key(config))
    if response.get("status") == "ok" and isinstance(config, dict):
        trusted[object_id] = {"version": response["version"], "digest": response["digest"]}
    return response


def cmd_share(sock, user_publickey, object_id, access_rights, expiration, signing_key,
              encryption_key=None, config=None):
    """Share or revoke access; if the object already has data, re-wrap CEK as a new version."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(user_publickey, str) and len(user_publickey) > 0
    assert isinstance(object_id, str) and len(object_id) > 0
    assert isinstance(access_rights, str) and len(access_rights) > 0
    assert isinstance(expiration, str) and len(expiration) > 0

    command = {
        "cmd": "share",
        "user_publickey": user_publickey,
        "object_id": object_id,
        "access_rights": access_rights,
        "expiration": expiration,
    }
    response = send_command(sock, command, signing_key, _pinned_server_key(config))
    if response.get("status") != "ok":
        return response

    # If sharing on an existing committed object, re-encrypt/re-wrap CEK for updated recipients
    if access_rights in ("read", "write") and encryption_key is not None:
        info_resp = cmd_info(sock, object_id, signing_key, config=config)
        if info_resp.get("status") == "ok" and info_resp["info"]["committed_version"] > 0:
            read_resp = cmd_read(sock, object_id, signing_key, encryption_key, config=config)
            if read_resp.get("status") == "ok":
                return cmd_write(
                    sock, object_id, read_resp["data"], signing_key, encryption_key, config=config
                )
    return response


def cmd_delete(sock, object_id, signing_key, config=None):
    """Delete an owned object and clear its local trusted version entry."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(object_id, str) and len(object_id) > 0
    command = {"cmd": "delete", "object_id": object_id}
    response = send_command(sock, command, signing_key, _pinned_server_key(config))
    if response.get("status") == "ok" and isinstance(config, dict):
        config.get("trusted_versions", {}).pop(object_id, None)
    return response


def cmd_get_version(sock, object_id, signing_key, config=None):
    """Query the server's authoritative committed version and digest."""
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(object_id, str) and len(object_id) > 0
    command = {"cmd": "get_version", "object_id": object_id}
    return send_command(sock, command, signing_key, _pinned_server_key(config))


def main(config_path):
    """Main client CLI entry point."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    config = load_config(config_path)

    server_ip = config.get("server_ip", "127.0.0.1")
    server_port = config.get("server_port", 8282)

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((server_ip, server_port))
        print(f"Connected to server at {server_ip}:{server_port}")
    except Exception as e:
        print(f"Failed to connect to server: {e}")
        return

    assert len(sys.argv) >= 3, "Usage: python client.py <config_file> <command> [args...]"
    command = sys.argv[2]

    signing_key, encryption_key = get_keypair_from_config(config)
    save_config(config_path, config)

    response = {"status": "error", "message": f"Unknown command: {command}"}
    if command == "signup":
        response = cmd_signup(sock, config, signing_key, encryption_key)
    elif command == "new":
        response = cmd_new(sock, config, signing_key)
    elif command == "list":
        response = cmd_list(sock, config, signing_key)
    elif command == "info":
        assert len(sys.argv) >= 4, "Usage: info <object_id>"
        response = cmd_info(sock, sys.argv[3], signing_key, config=config)
    elif command == "read":
        assert len(sys.argv) >= 4, "Usage: read <object_id>"
        response = cmd_read(sock, sys.argv[3], signing_key, encryption_key, config=config)
    elif command == "write":
        assert len(sys.argv) >= 5, "Usage: write <object_id> <data>"
        response = cmd_write(sock, sys.argv[3], sys.argv[4], signing_key, encryption_key, config=config)
    elif command == "share":
        assert len(sys.argv) >= 7, "Usage: share <user_publickey> <object_id> <access_rights> <expiration>"
        response = cmd_share(
            sock, sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6],
            signing_key, encryption_key, config=config,
        )
    elif command == "delete":
        assert len(sys.argv) >= 4, "Usage: delete <object_id>"
        response = cmd_delete(sock, sys.argv[3], signing_key, config=config)
    elif command == "get_version":
        assert len(sys.argv) >= 4, "Usage: get_version <object_id>"
        response = cmd_get_version(sock, sys.argv[3], signing_key, config=config)

    save_config(config_path, config)
    if response.get("status") == "ok":
        print(f"{command} successful: {response}")
    else:
        print(f"{command} failed: {response.get('message')}")

    sock.close()


if __name__ == "__main__":
    assert len(sys.argv) >= 2, "Usage: python client.py <config_file>"
    main(sys.argv[1])
