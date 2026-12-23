"""
test_secure_object_store.py - End-to-end TCP test suite for the completed
fa26cnt5410 Secure Object Store skeleton with rollback detection.
"""

import hashlib
import os
import secrets
import shutil
import socket
import tempfile
import threading
import time
import unittest

import client
import crypto
import server
import utils
from objects import Objects


class _TCPTestHarness(unittest.TestCase):
    """Spins up a real TCP server thread bound to 127.0.0.1:0 per test."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="cnt5410_test_")
        self.storage_root = os.path.join(self.tmpdir, "server_storage")
        self.state = server.ServerState(self.storage_root)

        self.srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv_sock.bind(("127.0.0.1", 0))
        self.srv_sock.listen(16)
        self.port = self.srv_sock.getsockname()[1]

        self._stop = False
        self._threads = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

        self.alice_cfg, self.alice_sign, self.alice_enc = self._make_user("alice", "pw-alice")
        self.bob_cfg, self.bob_sign, self.bob_enc = self._make_user("bob", "pw-bob")

    def _accept_loop(self):
        while not self._stop:
            try:
                self.srv_sock.settimeout(0.1)
                conn, addr = self.srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=server.handle_client,
                args=(conn, addr, self.storage_root, self.state),
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def tearDown(self):
        self._stop = True
        try:
            self.srv_sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2)
        for t in self._threads:
            t.join(timeout=1)
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _connect(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.port))
        return s

    def _make_user(self, username, password):
        cfg = {
            "username": username,
            "password": password,
            "salt": utils.bytes_to_b64(secrets.token_bytes(16)),
            "server_public_key_b64": utils.bytes_to_b64(self.state.public_key.public_bytes_raw()),
        }
        sign_k, enc_k = client.get_keypair_from_config(cfg)
        with self._connect() as sock:
            resp = client.cmd_signup(sock, cfg, sign_k, enc_k)
            self.assertEqual(resp["status"], "ok")
        return cfg, sign_k, enc_k


class TestNormalOperations(_TCPTestHarness):
    def test_new_write_and_read(self):
        with self._connect() as sock:
            new_r = client.cmd_new(sock, self.alice_cfg, self.alice_sign)
            self.assertEqual(new_r["status"], "ok")
            oid = new_r["object_id"]

            w_r = client.cmd_write(sock, oid, "Hello, World!", self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(w_r["status"], "ok")
            self.assertEqual(w_r["version"], 1)

            r_r = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(r_r["status"], "ok")
            self.assertEqual(r_r["data"], b"Hello, World!")
            self.assertEqual(r_r["version"], 1)

    def test_write_increments_version(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "v1 content", self.alice_sign, self.alice_enc, self.alice_cfg)
            w2 = client.cmd_write(sock, oid, "v2 content", self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(w2["status"], "ok")
            self.assertEqual(w2["version"], 2)

            r2 = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(r2["data"], b"v2 content")
            self.assertEqual(r2["version"], 2)

    def test_share_read_access_with_x25519_wrap(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "shared secret", self.alice_sign, self.alice_enc, self.alice_cfg)

            bob_pub_b64 = utils.bytes_to_b64(self.bob_sign.public_key().public_bytes_raw())
            sh = client.cmd_share(
                sock, bob_pub_b64, oid, "read", "never",
                self.alice_sign, self.alice_enc, self.alice_cfg,
            )
            self.assertEqual(sh["status"], "ok")
            self.assertEqual(sh["version"], 2)

            r_bob = client.cmd_read(sock, oid, self.bob_sign, self.bob_enc, self.bob_cfg)
            self.assertEqual(r_bob["status"], "ok")
            self.assertEqual(r_bob["data"], b"shared secret")

    def test_share_write_access(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "v1 by alice", self.alice_sign, self.alice_enc, self.alice_cfg)

            bob_pub_b64 = utils.bytes_to_b64(self.bob_sign.public_key().public_bytes_raw())
            client.cmd_share(
                sock, bob_pub_b64, oid, "write", "never",
                self.alice_sign, self.alice_enc, self.alice_cfg,
            )

            # Bob reads v2, then writes v3
            r_bob = client.cmd_read(sock, oid, self.bob_sign, self.bob_enc, self.bob_cfg)
            self.assertEqual(r_bob["status"], "ok")

            w_bob = client.cmd_write(sock, oid, "v3 by bob", self.bob_sign, self.bob_enc, self.bob_cfg)
            self.assertEqual(w_bob["status"], "ok")
            self.assertEqual(w_bob["version"], 3)

            r_alice = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(r_alice["data"], b"v3 by bob")

    def test_list_and_info_objects(self):
        with self._connect() as sock:
            oid1 = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            oid2 = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            bob_pub_b64 = utils.bytes_to_b64(self.bob_sign.public_key().public_bytes_raw())
            client.cmd_share(sock, bob_pub_b64, oid1, "read", "never", self.alice_sign)

            alice_list = client.cmd_list(sock, self.alice_cfg, self.alice_sign)
            self.assertEqual(set(alice_list["object_ids"]), {oid1, oid2})

            bob_list = client.cmd_list(sock, self.bob_cfg, self.bob_sign)
            self.assertIn(oid1, bob_list["shared_object_ids"])

            info_r = client.cmd_info(sock, oid1, self.alice_sign, self.alice_cfg)
            self.assertEqual(info_r["status"], "ok")
            self.assertEqual(info_r["info"]["object_id"], oid1)

    def test_delete_object(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "to be deleted", self.alice_sign, self.alice_enc, self.alice_cfg)

            d_r = client.cmd_delete(sock, oid, self.alice_sign, self.alice_cfg)
            self.assertEqual(d_r["status"], "ok")

            r_r = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(r_r["status"], "error")


class TestAuthorization(_TCPTestHarness):
    def test_unauthorized_read(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "alice secret", self.alice_sign, self.alice_enc, self.alice_cfg)

            r_bob = client.cmd_read(sock, oid, self.bob_sign, self.bob_enc, self.bob_cfg)
            self.assertEqual(r_bob["status"], "error")
            self.assertIn("permission", r_bob["message"].lower())

    def test_non_owner_cannot_delete(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "data", self.alice_sign, self.alice_enc, self.alice_cfg)
            bob_pub_b64 = utils.bytes_to_b64(self.bob_sign.public_key().public_bytes_raw())
            client.cmd_share(
                sock, bob_pub_b64, oid, "write", "never",
                self.alice_sign, self.alice_enc, self.alice_cfg,
            )

            d_bob = client.cmd_delete(sock, oid, self.bob_sign, self.bob_cfg)
            self.assertEqual(d_bob["status"], "error")
            self.assertIn("owner", d_bob["message"].lower())

    def test_revoke_and_expired_access(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "data", self.alice_sign, self.alice_enc, self.alice_cfg)
            bob_pub_b64 = utils.bytes_to_b64(self.bob_sign.public_key().public_bytes_raw())

            client.cmd_share(
                sock, bob_pub_b64, oid, "read", "never",
                self.alice_sign, self.alice_enc, self.alice_cfg,
            )
            self.assertEqual(client.cmd_read(sock, oid, self.bob_sign, self.bob_enc, self.bob_cfg)["status"], "ok")

            client.cmd_share(sock, bob_pub_b64, oid, "revoke", "0", self.alice_sign, config=self.alice_cfg)
            self.assertEqual(client.cmd_read(sock, oid, self.bob_sign, self.bob_enc, self.bob_cfg)["status"], "error")

            # Expired grant (10 seconds in the past)
            past_exp = str(int(time.time()) - 10)
            client.cmd_share(
                sock, bob_pub_b64, oid, "read", past_exp,
                self.alice_sign, self.alice_enc, self.alice_cfg,
            )
            self.assertEqual(client.cmd_read(sock, oid, self.bob_sign, self.bob_enc, self.bob_cfg)["status"], "error")


class TestReplayAndServerAuth(_TCPTestHarness):
    def test_replay_detection(self):
        cmd = {"cmd": "list", "object_id": self.alice_cfg["list_object_id"],
               "public_key": self.alice_sign.public_key().public_bytes_raw()}
        cmd_bytes = utils.serialize_command(cmd).encode("utf-8")
        cmd["authenticator"] = crypto.create_authenticator(hashlib.sha256(cmd_bytes).digest(), self.alice_sign)
        raw = utils.serialize_command(cmd).encode("utf-8")

        with self._connect() as sock:
            utils.send_message(sock, raw)
            r1 = utils.deserialize_command(utils.recv_message(sock).decode("utf-8"))
            self.assertEqual(r1["response"]["status"], "ok")

            # Replay exact same signed bytes
            utils.send_message(sock, raw)
            r2 = utils.deserialize_command(utils.recv_message(sock).decode("utf-8"))
            self.assertEqual(r2["response"]["status"], "error")
            self.assertIn("replay", r2["response"]["message"].lower())

    def test_server_trust_requires_pinned_key(self):
        wrong_key = crypto.ed25519.Ed25519PrivateKey.generate().public_key()
        self.alice_cfg["server_public_key_b64"] = utils.bytes_to_b64(wrong_key.public_bytes_raw())
        with self._connect() as sock:
            resp = client.cmd_list(sock, self.alice_cfg, self.alice_sign)
            self.assertEqual(resp["status"], "error")
            self.assertIn("signature", resp["message"].lower())


class TestTamperingAndRollback(_TCPTestHarness):
    def test_byte_tampering_in_ciphertext(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "sensitive data", self.alice_sign, self.alice_enc, self.alice_cfg)

            data_path, _ = Objects.get_path(oid, self.storage_root)
            pkg = utils.deserialize_command(Objects.get_data(data_path).decode("utf-8"))
            ct = bytearray(pkg["ciphertext"])
            ct[15] ^= 0xFF
            pkg["ciphertext"] = bytes(ct)
            Objects.write_data(data_path, utils.serialize_command(pkg).encode("utf-8"))

            res = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(res["status"], "error")

    def test_cross_object_substitution(self):
        with self._connect() as sock:
            oid_a = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            oid_b = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid_a, "data A", self.alice_sign, self.alice_enc, self.alice_cfg)
            client.cmd_write(sock, oid_b, "data B", self.alice_sign, self.alice_enc, self.alice_cfg)

            path_a, _ = Objects.get_path(oid_a, self.storage_root)
            path_b, _ = Objects.get_path(oid_b, self.storage_root)
            Objects.write_data(path_a, Objects.get_data(path_b))

            res = client.cmd_read(sock, oid_a, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(res["status"], "error")

    def test_rollback_old_package_on_disk(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "version 1", self.alice_sign, self.alice_enc, self.alice_cfg)
            data_path, _ = Objects.get_path(oid, self.storage_root)
            v1_bytes = Objects.get_data(data_path)

            client.cmd_write(sock, oid, "version 2", self.alice_sign, self.alice_enc, self.alice_cfg)

            # Storage attacker restores v1 bytes
            Objects.write_data(data_path, v1_bytes)
            res = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(res["status"], "error")
            self.assertIn("digest", res["message"].lower())

    def test_stale_server_commitment_rejected_by_client_history(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            w1 = client.cmd_write(sock, oid, "version 1", self.alice_sign, self.alice_enc, self.alice_cfg)
            data_path, _ = Objects.get_path(oid, self.storage_root)
            v1_bytes = Objects.get_data(data_path)

            client.cmd_write(sock, oid, "version 2", self.alice_sign, self.alice_enc, self.alice_cfg)

            # Controlled fixture: revert both disk and server commitment to v1
            Objects.write_data(data_path, v1_bytes)
            self.state.committed_versions[oid]["version"] = 1
            self.state.committed_versions[oid]["digest"] = w1["digest"]

            res = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(res["status"], "error")
            self.assertIn("rollback", res["message"].lower())

    def test_fresh_client_downloads_latest(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "v1", self.alice_sign, self.alice_enc, self.alice_cfg)
            client.cmd_write(sock, oid, "v2", self.alice_sign, self.alice_enc, self.alice_cfg)

            fresh_cfg = {
                "username": self.alice_cfg["username"],
                "server_public_key_b64": self.alice_cfg["server_public_key_b64"],
            }
            res = client.cmd_read(sock, oid, self.alice_sign, self.alice_enc, fresh_cfg)
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["data"], b"v2")
            self.assertEqual(fresh_cfg["trusted_versions"][oid]["version"], 2)

    def test_competing_update_rejected(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            client.cmd_write(sock, oid, "v1", self.alice_sign, self.alice_enc, self.alice_cfg)
            bob_pub_b64 = utils.bytes_to_b64(self.bob_sign.public_key().public_bytes_raw())
            client.cmd_share(
                sock, bob_pub_b64, oid, "write", "never",
                self.alice_sign, self.alice_enc, self.alice_cfg,
            )

            # Bob reads v2, then Alice advances to v3; Bob's stale local state (v2) conflicts
            client.cmd_read(sock, oid, self.bob_sign, self.bob_enc, self.bob_cfg)
            w_alice = client.cmd_write(sock, oid, "v3 by alice", self.alice_sign, self.alice_enc, self.alice_cfg)
            self.assertEqual(w_alice["version"], 3)

            w_bob = client.cmd_write(sock, oid, "v3 by bob", self.bob_sign, self.bob_enc, self.bob_cfg)
            self.assertEqual(w_bob["status"], "error")
            self.assertIn("version conflict", w_bob["message"].lower())

    def test_get_version_commit_status(self):
        with self._connect() as sock:
            oid = client.cmd_new(sock, self.alice_cfg, self.alice_sign)["object_id"]
            w1 = client.cmd_write(sock, oid, "v1", self.alice_sign, self.alice_enc, self.alice_cfg)
            gv = client.cmd_get_version(sock, oid, self.alice_sign, self.alice_cfg)
            self.assertEqual(gv["status"], "ok")
            self.assertEqual(gv["version"], 1)
            self.assertEqual(gv["digest"], w1["digest"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
