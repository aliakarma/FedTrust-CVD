"""Supporting mechanisms: signed inbox, evidence encryption, audit log, affected-party routing."""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .canonical import canonical, digest, same


class Inbox:
    """Replay state lives in memory only and does not survive a restart."""

    def __init__(self, me, registry, revoked=()):
        self.me, self.reg, self.revoked = me, registry, set(revoked)
        self.nonces, self.seq = set(), {}

    def accept(self, st, now):
        if not self.reg.verify(st, "envelope"):
            return False
        b, who = st["body"], st["signer"]
        key = (who, b["case"])
        if (who in self.revoked or b["to"] != self.me or now > b["expires"]
                or (who, b["nonce"]) in self.nonces or b["seq"] <= self.seq.get(key, -1)):
            return False
        self.nonces.add((who, b["nonce"]))
        self.seq[key] = b["seq"]
        return True


def encrypt(key, obj, case, revision):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, canonical(obj), canonical([case, revision]))


def decrypt(key, blob, case, revision):
    """Return the plaintext bytes, or None when authentication fails."""
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], canonical([case, revision]))
    except InvalidTag:
        return None


class AuditLog:
    """One local replica. Appends an event only with q distinct validator signatures."""

    def __init__(self, registry, q=3):
        self.reg, self.q, self.entries = registry, q, []

    def head(self):
        return digest("CVD:event", self.entries[-1][0]) if self.entries else "0" * 64

    def certificate_ok(self, event, cert):
        signers = {s["signer"] for s in cert}
        return (len(signers) == len(cert) >= self.q
                and all(self.reg.role(s["signer"]) == "validator" and self.reg.verify(s, "event")
                        and same(s["body"], event) for s in cert))

    def append(self, event, cert):
        if (event["height"] != len(self.entries) or event["prev"] != self.head()
                or not self.certificate_ok(event, cert)):
            return False
        self.entries.append((event, cert))
        return True

    def valid(self):
        prev = "0" * 64
        for i, (e, cert) in enumerate(self.entries):
            if e["height"] != i or e["prev"] != prev or not self.certificate_ok(e, cert):
                return False
            prev = digest("CVD:event", e)
        return True


def route(record):
    """PHP-informed routing. Returns (send a scoped defensive notice, status)."""
    if record["component"] != "php" or not record["web"] or not record["consented"]:
        return False, "out of scope"
    if record["version"] is None:
        return True, "unknown"
    fixed = record["backport"] or tuple(record["version"]) >= tuple(record["fixed_in"])
    if fixed and not record["process_verified"]:
        return True, "unknown"
    return (False, "fixed") if fixed else (True, "potentially affected")
