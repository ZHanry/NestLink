
"""Independent WebCrypto/CNG interoperability fixture. Generates only disposable keys."""
import json
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Identity:
    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()


class Channel:
    def __init__(self, identity, me, j):
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(j["publicKey"]))
        shared = identity.private.exchange(ec.ECDH(), key)
        salt = ("call/" + j["sid"] + "/" + j["viewerNonce"] + "/" + j["hostNonce"]).encode()

        def derive(sender, recipient):
            info = ("NestLink/1/" + sender + "/" + recipient).encode()
            return AESGCM(HKDF(hashes.SHA256(), 32, salt, info).derive(shared))

        self.tx, self.rx = derive(me, j["id"]), derive(j["id"], me)
        self.prefix = b"R" + j["sid"].encode()
        self.serial = 0

    def seal(self, message):
        if isinstance(message, dict):
            message = b"J" + json.dumps(message).encode()
        self.serial += 1
        iv = self.serial.to_bytes(12, "big")
        return self.prefix + iv[4:] + self.tx.encrypt(iv, message, None)

    def open(self, data):
        assert data.startswith(self.prefix)
        iv = bytes(4) + data[17:25]
        return self.rx.decrypt(iv, data[25:], None)

    def event(self, ws, kind=None):
        for _ in range(40):
            msg = ws.recv(timeout=10)
            if isinstance(msg, str):
                assert json.loads(msg)["op"] not in ("error", "ended"), msg
                continue
            clear = self.open(msg)
            if clear.startswith(b"J"):
                j = json.loads(clear[1:])
                if kind is None or j["kind"] == kind:
                    return j
        raise AssertionError(kind)
