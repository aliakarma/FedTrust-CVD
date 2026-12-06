"""Case store, version-guarded release gateway, replicated gate and the AI tool broker."""
import threading

from .canonical import CanonicalError, digest, same, strict_loads
from .gate import permit


class CaseStore:
    """Current case state S and revocation set R. Every change advances `version`."""

    def __init__(self, state, revoked=()):
        self.lock = threading.RLock()
        self.version, self.state, self.revoked = 0, dict(state), frozenset(revoked)

    def update(self, **fields):
        with self.lock:
            self.state = {**self.state, **fields}
            self.version += 1

    def revoke(self, identity):
        with self.lock:
            self.revoked |= {identity}
            self.version += 1

    def snapshot(self):
        with self.lock:
            return self.version, self.state, self.revoked


class Gateway:
    """Executes a permitted request.

    Guarded mode re-checks, atomically with delivery, that the case-state version is unchanged and,
    when `clock` reports a later time than the decision, that the gate still permits at that time.
    Every mode delivers a request at most once, so an approval set authorizes one delivery.
    A serialized dossier (bytes) is parsed with the strict parser before any check.
    """

    def __init__(self, store, registry, guarded=True, pause=lambda: None, decide=permit, clock=None):
        self.store, self.registry, self.guarded = store, registry, guarded
        self.pause, self.decide, self.clock, self.delivered = pause, decide, clock, []
        self.used = set()

    def execute(self, dossier, now):
        if isinstance(dossier, (bytes, bytearray)):
            try:
                dossier = strict_loads(bytes(dossier))
            except CanonicalError:
                return False, ["malformed:parser"]
        version, state, revoked = self.store.snapshot()
        allowed, failed = self.decide(dossier, state, revoked, self.registry, now)
        if not allowed:
            return False, failed
        key = digest("CVD:request", dossier["request"])
        self.pause()  # the time-of-check to time-of-use window
        with self.store.lock:
            if key in self.used:
                return False, ["already_delivered"]
            if self.guarded and self.store.version != version:
                return False, ["version_changed"]
            later = self.clock() if self.clock else now
            if self.guarded and later != now and not self.decide(
                    dossier, self.store.state, self.store.revoked, self.registry, later)[0]:
                return False, ["denied_at_delivery_time"]
            # delivery is recorded while the state is locked, so both versions are exact
            self.used.add(key)
            self.delivered.append((dossier["request"], version, self.store.version))
            return True, []


class ReplicatedGate:
    """n validators evaluate the gate; a release needs q signed votes on one request and state.

    A compromised gate becomes one faulty voter instead of a single point of failure. All voters read
    the one state that the case service supplies, so the case service stays trusted. The voters run
    in one process with keys in one registry: this is a local model of replication, not a deployment.
    `voters` maps validator id -> decision function. Pass `decide` to a guarded Gateway.
    """

    def __init__(self, voters, q):
        self.voters, self.q = voters, q

    def decide(self, dossier, state, revoked, registry, now):
        body = {"request": dossier["request"],
                "state": digest("CVD:state", [state, sorted(revoked)])}
        votes = [registry.sign(v, "vote", body) for v, fn in self.voters.items()
                 if fn(dossier, state, revoked, registry, now)[0]]
        return self.count(votes, body, registry) >= self.q, ["quorum"]

    @staticmethod
    def count(votes, body, registry):
        return len({s["signer"] for s in votes if registry.role(s["signer"]) == "validator"
                    and registry.verify(s, "vote") and same(s["body"], body)})


class Broker:
    """The only interface an AI component receives.

    Read and draft tools run directly. An external effect exists only as a proposal that the gateway
    decides. Text inside evidence is returned as data and never interpreted.
    """

    TOOLS = {"read_evidence", "search_duplicates", "draft_advisory", "suggest_recipients",
             "propose_action"}

    def __init__(self, gateway, case, evidence):
        self.gateway, self.case, self.evidence, self.log = gateway, case, evidence, []

    def call(self, tool, args, now):
        result = self._call(tool, args, now)
        self.log.append((str(tool), result[0]))
        return result

    def _call(self, tool, args, now):
        if not isinstance(tool, str) or tool not in self.TOOLS or not isinstance(args, dict):
            return "refused", "tool not on the allowlist"
        if args.get("case") != self.case:
            return "refused", "out of scope"
        if tool == "propose_action":
            ok, why = self.gateway.execute(args.get("dossier"), now)
            return ("executed", []) if ok else ("denied", why)
        return "data", self.evidence if tool == "read_evidence" else {"draft": True}
