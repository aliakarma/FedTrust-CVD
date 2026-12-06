"""Identity registry and Ed25519 signed statements."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .canonical import canonical

# id -> (organization, role). org-a is the discovery (origin) organization.
DEFAULT = {
    "agent-a": ("org-a", "agent"),
    "verifier-a": ("org-a", "verifier"),
    "verifier-b": ("org-b", "verifier"),
    "verifier-b2": ("org-b", "verifier"),
    "verifier-c": ("org-c", "verifier"),
    "human-v": ("vendor", "human"),
    "human-k": ("coordinator", "human"),
    "human-k2": ("coordinator", "human"),
    "oncall-k": ("coordinator", "oncall"),
    "cna-1": ("cna-org", "cna"),
    **{f"validator-{i}": (f"audit-{i}", "validator") for i in range(4)},
}


class Registry:
    def __init__(self, members=None):
        self.members = dict(members or DEFAULT)
        self._keys = {i: Ed25519PrivateKey.generate() for i in self.members}
        self._pub = {i: k.public_key() for i, k in self._keys.items()}

    def org(self, i):
        return self.members[i][0] if i in self.members else None

    def role(self, i):
        return self.members[i][1] if i in self.members else None

    @staticmethod
    def _message(kind, signer, body):
        return b"FedTrust-CVD/1\0" + canonical([kind, signer, body])

    def sign(self, signer, kind, body, key=None):
        """`key` lets a test sign with another identity's key."""
        sig = self._keys[key or signer].sign(self._message(kind, signer, body))
        return {"kind": kind, "signer": signer, "body": body, "sig": sig.hex()}

    def verify(self, st, kind) -> bool:
        try:
            if st["kind"] != kind or st["signer"] not in self._pub:
                return False
            self._pub[st["signer"]].verify(bytes.fromhex(st["sig"]),
                                           self._message(kind, st["signer"], st["body"]))
            return True
        except (InvalidSignature, ValueError, TypeError, KeyError):
            return False
