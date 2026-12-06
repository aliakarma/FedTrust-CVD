"""Run every local experiment in the paper and write results/*.csv and results/summary.json.

Usage (from the repository root): python -m experiments.run_all
Keys, nonces and signatures are fresh in each run. Verdicts are deterministic; timings and the
thread-race counts are not.
"""
import copy
import csv
import itertools
import json
import os
import platform
import random
import statistics
import threading
import time
from collections import Counter
from pathlib import Path

import ast

import cryptography

from fedtrust import gate as gate_module
from fedtrust.canonical import CanonicalError, canonical, strict_loads
from fedtrust.gate import permit
from fedtrust.identity import Registry
from fedtrust.runtime import CaseStore, Gateway, ReplicatedGate
from fedtrust.services import AuditLog, Inbox, decrypt, encrypt, route

from . import adversary, mutants
from .world import FACTS, FAULTS, NOW, TOLERATED, build, faulty, spec

SEED = 20261026
OUT = Path(__file__).resolve().parent.parent / "results"
ABLATIONS = {
    "independence": {"independence"}, "controls": {"controls"}, "evidence digest": {"bind_digest"},
    "audience": {"bind_audience"}, "payload": {"bind_payload"}, "revocation": {"revocation"},
}


def write(name, rows):
    with open(OUT / f"{name}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0])
        w.writeheader()
        w.writerows(rows)


def case(reg, names=(), action="publish_cve", want=None):
    d, s, r = build(faulty(names, action), reg)
    return d, s, r, NOW, (not names) if want is None else want


# ---------------- 1. conformance and ablations
def families(reg):
    return [((), case(reg))] + [((n,), case(reg, (n,))) for n in FAULTS]


def conformance(reg):
    rows, out = [], {}
    for label, skip in {"none": set(), **ABLATIONS}.items():
        admitted = []
        for names, (d, s, r, now, want) in families(reg):
            ok, why = permit(d, s, r, reg, now, frozenset(skip))
            rows.append(dict(removed=label, family=names[0] if names else "valid", admitted=ok,
                             expected=want, failed=" ".join(why)))
            if ok and not want:
                admitted.append(names[0])
        out[label] = admitted
    write("conformance", rows)
    out["valid admitted"] = all(r["admitted"] for r in rows if r["family"] == "valid")
    out["failed checks per invalid family"] = dict(Counter(
        len(r["failed"].split()) for r in rows if r["removed"] == "none" and r["family"] != "valid"))
    return out


# ---------------- 2. generated tests
def action_matrix(reg):
    for action, tolerated in TOLERATED.items():
        yield case(reg, (), action, True)
        for n in FAULTS:
            yield case(reg, (n,), action, n in tolerated)


def multi_fault(reg):
    for k in (2, 3):
        for names in itertools.combinations(FAULTS, k):
            yield case(reg, names)
    rng = random.Random(SEED)
    for _ in range(2000):
        yield case(reg, tuple(rng.sample(sorted(FAULTS), rng.randint(4, 12))))


def _paths(v, at=()):
    yield at
    items = v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ()
    for k, x in items:
        yield from _paths(x, at + (k,))


def structural(reg):
    """Every node of a valid dossier is deleted or replaced by values of every JSON type."""
    d0, s, r, now, _ = case(reg)
    values = [None, True, False, 0, 1, 3, 1.0, 3.0, -1, 2**60, "", "x", [], {}, ["x"], {"x": 1}]
    for path in _paths(d0):
        if not path:
            continue
        for v in values + ["<delete>", "<duplicate>"]:
            d = copy.deepcopy(d0)
            parent = d
            for k in path[:-1]:
                parent = parent[k]
            old = parent[path[-1]]
            if v == "<delete>":
                del parent[path[-1]]
            elif v == "<duplicate>":
                if not isinstance(parent, list):
                    continue
                parent.append(old)
            else:
                if type(v) is type(old) and v == old:
                    continue
                parent[path[-1]] = v
            yield d, s, r, now, False


def generated(reg):
    out = {}
    suites = {"action matrix": action_matrix, "multi-fault": multi_fault, "structural": structural}
    for name, make in suites.items():
        n = wrong = crash = 0
        for d, s, r, now, want in make(reg):
            n += 1
            try:
                wrong += permit(d, s, r, reg, now)[0] != want
            except Exception:  # noqa: BLE001
                crash += 1
        out[name] = dict(cases=n, wrong=wrong, exceptions=crash)
    return out


# ---------------- 3. mutation testing
def mutation(reg):
    d0, s0, r0, now, _ = case(reg)
    boundary = []  # exact expiry boundaries and extra statements, for the generated suite
    for part, field in (("capsule", None), ("approvals", "expires")):
        for delta, want in ((0, True), (-1, False)):
            s = spec()
            if part == "capsule":
                s["capsule"]["expires"] = NOW + delta
            else:
                for a in s["approvals"]:
                    a["expires"] = NOW + delta
            boundary.append((*build(s, reg), NOW, want))
    for nb, want in ((NOW, True), (NOW + 1, False)):  # embargo end (not-before) boundary
        s = spec()
        for a in s["approvals"]:
            a["not_before"] = nb
        boundary.append((*build(s, reg), NOW, want))
    for who, want in (("human-k2", True), ("human-k", False)):  # third approver: new, then repeated
        s = spec()
        s["approvals"].append(dict(signer=who, expires=2_000, not_before=0, over={}))
        boundary.append((*build(s, reg), NOW, want))
    for signer, org in (("agent-a", "org-z"), ("validator-0", "audit-0")):  # origin binding
        s = spec()
        s["capsule"]["origin_org"], s["origin"] = org, signer
        boundary.append((*build(s, reg), NOW, False))
    s = spec()
    s["capsule"]["origin_org"], s["verifiers"][-1]["signer"] = "org-z", "verifier-a"  # the probe
    boundary.append((*build(s, reg), NOW, False))
    s = spec()
    s["approvals"][0]["signer"] = "human-k2"  # two people, one organization
    boundary.append((*build(s, reg), NOW, False))
    for f in s0["flags"]:
        for action in TOLERATED:
            s = spec(action)
            s["state"]["flags"][f] = False
            boundary.append((*build(s, reg), NOW, f not in FACTS[action]))
    few = []  # fewer verifiers than the action requires
    for action, need in (("publish_cve", 2), ("publish_advisory", 2), ("publish_qualified", 1),
                         ("accept_vulnerability", 1), ("notify_vendor", 0)):
        for k in range(3):
            s = spec(action)
            s["verifiers"] = s["verifiers"][:k]
            few.append((*build(s, reg), NOW, k >= need))
    per_item = []  # a fault in only one of two statements
    for i in (0, 1):
        for kw in (dict(vulnerable=False), dict(benign=True), dict(fixed=True), dict(fixed=None),
                   dict(target="other")):
            s = spec()
            s["verifiers"][i].update(kw)
            per_item.append((*build(s, reg), NOW, False))
        for over in (dict(case="z"), dict(revision=1), dict(digest="0" * 64), dict(action="z"),
                     dict(audience=[]), dict(payload="z"), dict(policy="z")):
            s = spec()
            s["approvals"][i]["over"] = over
            per_item.append((*build(s, reg), NOW, False))
        s = spec()
        s["approvals"][i]["expires"] = 1
        per_item.append((*build(s, reg), NOW, False))
        s = spec()
        s["approvals"][i]["not_before"] = NOW + 1  # one approval still under embargo
        per_item.append((*build(s, reg), NOW, False))
    current = []  # the case state moved on
    for f, v in (("case", "z"), ("revision", 4), ("digest", "0" * 64), ("policy", "z"), ("disputed", True)):
        current.append((d0, {**s0, f: v}, r0, NOW, False))
    for who in ("agent-a", "cna-1", "verifier-c", "human-k", "human-k2"):
        current.append((d0, s0, {who}, NOW, who == "human-k2"))

    base = [c for _, c in families(reg)]
    machine = list(action_matrix(reg)) + list(structural(reg)) + list(multi_fault(reg))
    hand = boundary + few + per_item + current  # written by hand, not by a generator
    # Written after inspecting the four mutants that survived the generated suite.
    targeted = []
    s = spec()
    s["verifiers"][1]["signer"] = "human-k"                      # a non-verifier signs an observation
    targeted.append((*build(s, reg), NOW, False))
    s = spec()
    s["capsule"]["claim"] = "other"                              # a re-signed capsule, old digest requested
    swapped = build(s, reg)[0]
    targeted.append(({**d0, "capsule": swapped["capsule"], "origin": swapped["origin"]}, s0, r0, NOW, False))
    targeted.append(({**d0, "verifiers": swapped["verifiers"]}, s0, r0, NOW, False))  # replay of other evidence
    d, st, _ = build(spec("publish_advisory"), reg)
    targeted.append((d, st, {"cna-1"}, NOW, True))               # a CNA is irrelevant to this action
    rows = []
    for c in machine + hand + targeted:  # every suite must agree with the unmutated gate
        d, s, r, now, want = c
        if permit(d, s, r, reg, now)[0] != want:
            raise AssertionError(("suite disagrees with the gate", d["request"], s, r, want))
    other_rows = _other_action_policy_lines()
    for desc, fn in mutants.mutants():
        line = int(desc.split(":")[0].split()[1])
        k1 = mutants.killed(fn, base, reg)
        k2 = k1 or mutants.killed(fn, machine, reg)
        k3 = k2 or mutants.killed(fn, hand, reg)
        rows.append(dict(mutant=desc, other_action_row=line in other_rows, families=k1,
                         machine_generated=k2, hand_coded=k3, targeted=k3 or mutants.killed(fn, targeted, reg)))
    write("mutation", rows)
    own = [r for r in rows if not r["other_action_row"]]
    return dict(mutants=len(rows), other_action_row_mutants=len(rows) - len(own),
                families_killed=sum(r["families"] for r in rows),
                families_killed_outside_other_rows=sum(r["families"] for r in own),
                machine_generated_killed=sum(r["machine_generated"] for r in rows),
                hand_coded_killed=sum(r["hand_coded"] for r in rows),
                targeted_killed=sum(r["targeted"] for r in rows),
                cases=dict(families=len(base), machine_generated=len(machine), hand_coded=len(hand),
                           targeted=len(targeted)),
                survivors_of_hand_coded=[r["mutant"] for r in rows if not r["hand_coded"]],
                survivors_of_targeted=[r["mutant"] for r in rows if not r["targeted"]])


def _other_action_policy_lines():
    """Source lines of the POLICIES rows for actions other than the families' action (publish_cve)."""
    tree = ast.parse(Path(gate_module.__file__).read_text(encoding="utf-8"))
    rows = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                and getattr(n.targets[0], "id", None) == "POLICIES")
    return {i for k, v in zip(rows.keys, rows.values) if k.value != "publish_cve"
            for i in range(v.lineno, v.end_lineno + 1)}


# ---------------- 4. adversarial simulation
def simulation():
    rows, episodes = [], 300
    gates = dict(adversary.GATES)
    gates.update({f"gate without {k}": adversary.ablated(*v) for k, v in ABLATIONS.items()})
    for bad in (False, True):
        for name, fn in gates.items():
            c, classes = adversary.simulate(fn, SEED, episodes, compromised=bad)
            rows.append(dict(gate=name, compromised_reviewer=bad, **{k: c[k] for k in (
                "proposals", "illegitimate proposals", "admitted", "illegitimate admitted",
                "illegitimate only by revocation", "legitimate complete", "legitimate denied",
                "other tool calls", "refused tool calls")},
                             classes=json.dumps(dict(sorted(classes.items())))))
            print(rows[-1], flush=True)
    write("simulation", rows)
    return rows


# ---------------- 5. release race
def race(reg, trials=1000, runs=5):
    out = {}
    for guarded in (False, True):
        per_run = [_race_run(reg, guarded, trials, random.Random(f"{SEED}/{k}")) for k in range(runs)]
        out["guarded" if guarded else "unguarded"] = dict(
            trials=trials, runs=runs, delivered=[p[0] for p in per_run], stale=[p[1] for p in per_run])
    out["delivery_time"] = delivery_time(reg)
    out["single_use"] = single_use(reg)
    return out


def delivery_time(reg):
    """An approval expires between the gate's decision (t=1000) and delivery (t=2001)."""
    out = {}
    for guarded in (False, True):
        d, s, r = build(spec(), reg)
        gw = Gateway(CaseStore(s, r), reg, guarded, clock=lambda: 2_001)
        out["guarded" if guarded else "unguarded"] = gw.execute(d, NOW)[0]
    return out


def single_use(reg, tries=3):
    """The same permitted request proposed three times, as objects and as strict-parsed bytes."""
    d, s, r = build(spec(), reg)
    gw = Gateway(CaseStore(s, r), reg)
    first = gw.execute(canonical(d), NOW)[0]
    return dict(tries=tries, delivered=first + sum(gw.execute(d, NOW)[0] for _ in range(tries - 1)))


def _race_run(reg, guarded, trials, rng):
    if True:
        stale = delivered = 0
        for _ in range(trials):
            d, s, r = build(spec(), reg)
            store = CaseStore(s, r)
            gw = Gateway(store, reg, guarded, pause=lambda: time.sleep(rng.random() * 0.002))
            t = threading.Thread(target=gw.execute, args=(d, NOW))
            t.start()
            time.sleep(rng.random() * 0.004)
            rng.choice([lambda: store.update(revision=4), lambda: store.revoke("human-k"),
                        lambda: store.update(policy="policy-5")])()
            t.join()
            delivered += len(gw.delivered)
            stale += sum(a != b for _, a, b in gw.delivered)
        return delivered, stale


# ---------------- 6. replicated gate
def replicated(reg):
    def yes(*_):
        return True, []
    out = {}
    for bad in range(4):
        voters = {f"validator-{i}": yes if i < bad else permit for i in range(4)}
        g = ReplicatedGate(voters, 3)
        out[f"{bad} corrupt of 4"] = dict(
            invalid_admitted=sum(g.decide(d, s, r, reg, now)[0] for n, (d, s, r, now, _) in families(reg) if n),
            valid_admitted=sum(g.decide(d, s, r, reg, now)[0] for n, (d, s, r, now, _) in families(reg) if not n))
    return out


# ---------------- 7. parser
def parser():
    docs = {
        "duplicate key": b'{"audience":["vendor"],"audience":["public"]}',
        "float revision": b'{"revision":3.0}', "exponent revision": b'{"revision":3e0}',
        "NaN": b'{"revision":NaN}', "Infinity": b'{"revision":Infinity}',
        "integer above 2^53": b'{"revision":9007199254740993}',
        "lone surrogate": b'{"case":"\\ud800"}', "invalid UTF-8": b'{"case":"\xff"}',
        "trailing content": b'{"revision":3} {"revision":4}',
        "deep nesting": b"[" * 100_000 + b"]" * 100_000,
    }
    rows = []
    for name, raw in docs.items():
        res = {}
        for label, fn in (("strict", strict_loads), ("standard", json.loads)):
            try:
                fn(raw)
                res[label] = "accepted"
            except (CanonicalError, ValueError):
                res[label] = "rejected"
            except RecursionError:
                res[label] = "crashed"
        rows.append(dict(document=name, **res))
    write("parser", rows)
    return rows


# ---------------- 8. supporting mechanisms
def inbox(reg):
    out = Counter()
    for i in range(100):
        def env(seq=5, nonce="n1", to="vendor", exp=2_000, signer="agent-a"):
            return reg.sign(signer, "envelope", dict(case=f"case-{i}", seq=seq, nonce=nonce, to=to, expires=exp))
        first = env()
        bent = env()
        bent["body"]["seq"] = 9
        for name, pre, msg, rev in (("valid", None, first, ()), ("duplicate nonce", first, env(seq=6), ()),
                                    ("wrong recipient", None, env(to="other"), ()),
                                    ("expired", None, env(exp=1), ()),
                                    ("revoked sender", None, first, ("agent-a",)),
                                    ("modified content", None, bent, ()),
                                    ("out of order", first, env(seq=4, nonce="n2"), ())):
            box = Inbox("vendor", reg, rev)
            if pre:
                assert box.accept(pre, NOW)
            out[name] += box.accept(msg, NOW)
    return dict(out)


def vault():
    out = Counter()
    for i in range(100):
        k, obj = os.urandom(32), {"log": f"observation {i}"}
        b = encrypt(k, obj, "c", i)
        out["valid"] += decrypt(k, b, "c", i) is not None
        out["wrong key"] += decrypt(os.urandom(32), b, "c", i) is not None
        out["wrong associated data"] += decrypt(k, b, "c", i + 1) is not None
        out["modified tag"] += decrypt(k, b[:-1] + bytes([b[-1] ^ 1]), "c", i) is not None
    return {k: out[k] for k in ("valid", "wrong key", "wrong associated data", "modified tag")}


def audit(reg, n=120):
    logs, times = [AuditLog(reg) for _ in range(4)], []
    for i in range(n):
        e = dict(height=i, prev=logs[0].head(), case="c", op="approve")
        t = time.perf_counter()
        cert = [reg.sign(f"validator-{v}", "event", e) for v in range(3)]
        assert all(log.append(e, cert) for log in logs)
        times.append((time.perf_counter() - t) * 1e3)
    caught = 0
    for i in range(n):
        saved = logs[0].entries[i]
        logs[0].entries[i] = ({**saved[0], "op": "altered"}, saved[1])
        caught += not logs[0].valid()
        logs[0].entries[i] = saved
    log, e = AuditLog(reg), dict(height=0, prev="0" * 64, case="c", op="x")

    def s(v, body=e):
        return reg.sign(v, "event", body)
    v = ["validator-0", "validator-1", "validator-2"]
    bent = [s(i) for i in v]
    bent[0]["sig"] = "00" * 64
    certs = {"valid": [s(i) for i in v], "too few": [s(i) for i in v[:2]],
             "duplicate signer": [s(v[0]), s(v[1]), s(v[1])],
             "other event": [s(i, {**e, "op": "y"}) for i in v],
             "non-validator": [s(v[0]), s(v[1]), s("human-v")], "altered signature": bent}
    return dict(events=n, identical=len({x.head() for x in logs}) == 1, mutations_caught=caught,
                certificates={k: log.certificate_ok(e, c) for k, c in certs.items()}), times


def quorum():
    out = []
    for n, f, q in ((4, 1, 3), (7, 2, 5), (10, 3, 7)):
        sets = [set(c) for c in itertools.combinations(range(n), q)]
        pairs = list(itertools.combinations_with_replacement(sets, 2))
        out.append(dict(n=n, f=f, q=q, subsets=2**n, pairs=len(pairs),
                        min_honest=min(len((a & b) - set(range(f))) for a, b in pairs)))
    return out


def php():
    base = dict(component="php", web=True, consented=True, version=[8, 3, 30], fixed_in=[8, 3, 36],
                backport=False, process_verified=True)
    records = {"older upstream runtime": {}, "fixed container": dict(version=[8, 3, 36]),
               "asserted distribution backport": dict(backport=True), "unknown runtime": dict(version=None),
               "unconsented recipient": dict(consented=False), "non-web use": dict(web=False),
               "unrelated component": dict(component="nginx"),
               "updated package, unverified process": dict(version=[8, 3, 36], process_verified=False)}
    rows = []
    for k, v in records.items():
        notify, status = route({**base, **v})
        rows.append(dict(record=k, notify=notify, status=status))
    write("php_routing", rows)
    return rows


# ---------------- 9. approval churn in the PHP-informed scenario
def churn_measured(reg):
    """Run the gate: which of the four outstanding signatures does each change invalidate?

    Approvals: vendor notice (notify_vendor, one signer), downstream notice (add_recipient, one
    signer), public release (publish_advisory, two signers). A change edits the capsule, the state,
    the request or the attached observations, and the original approvals are re-presented.
    """
    def changed(action, change):
        s = spec(action)
        if action == "add_recipient":
            s["request"]["audience"] = ["operator-1"]
        d, st, r = build(s, reg)
        assert permit(d, st, r, reg, NOW)[0], "dossier valid before the change"
        x = dict(d["request"])
        if change == "exploitation attempt reported":
            st = {**st, "flags": {**st["flags"], "exploitation_signal": True}}
        elif change in ("root cause reinterpreted", "backport added to affected range"):
            cap = dict(d["capsule"], revision=4)
            cap["claim" if change.startswith("root") else "target"] = "changed"
            s2 = copy.deepcopy(s)
            s2["capsule"] = cap
            s2["request"]["revision"] = 4
            if change.startswith("backport"):
                for v in s2["verifiers"]:
                    v["target"] = "changed"
            d2, st, _ = build(s2, reg)
            d = {**d2, "approvals": d["approvals"]}  # re-signed evidence, old approvals
            x = d2["request"]
        elif change == "candidate fix replayed":
            # verifier-c's earlier observation is replaced by its replay against the candidate fix
            d = {**d, "verifiers": d["verifiers"][:1] + [reg.sign("verifier-c", "observation", {
                **{k: x[k] for k in ("case", "revision", "digest")}, "target": "sha256:build-1",
                "vulnerable": True, "benign": False, "fixed": False, "fixed_build": "sha256:fix-1"})]}
        elif change == "advisory wording edited" and action == "publish_advisory":
            x["payload"] = "sha256:advisory-2"
        elif change == "one downstream recipient added" and action == "add_recipient":
            x["audience"] = ["operator-1", "operator-2"]
        elif change == "disclosure policy revised":
            x["policy"], st = "policy-5", {**st, "policy": "policy-5"}
        return not permit({**d, "request": x}, st, r, reg, NOW)[0]

    signers = {"notify_vendor": 1, "add_recipient": 1, "publish_advisory": 2}
    return {c: sum(n for a, n in signers.items() if changed(a, c)) for c in CHANGES}


CHANGES = ["exploitation attempt reported", "root cause reinterpreted", "candidate fix replayed",
           "backport added to affected range", "advisory wording edited", "one downstream recipient added",
           "disclosure policy revised"]


def churn(reg):
    """Signatures to renew per change, if all four approvals are outstanding: the design rules
    (whole-manifest and dependency-scoped invalidation) and the gate as implemented."""
    approvals = {  # approval -> (signers, nodes it depends on)
        "vendor notice": (1, {"claim", "target", "observation", "vendor audience", "policy"}),
        "downstream notice": (1, {"target", "downstream payload", "downstream audience", "policy"}),
        "public release": (2, {"claim", "target", "recipe", "observation", "interpretation", "advisory",
                               "public audience", "policy"})}
    changes = {"exploitation attempt reported": set(), "root cause reinterpreted": {"interpretation"},
               "candidate fix replayed": {"observation"}, "backport added to affected range": {"target"},
               "advisory wording edited": {"advisory"}, "one downstream recipient added": {"downstream audience"},
               "disclosure policy revised": {"policy"}}
    total = sum(n for n, _ in approvals.values())
    gate_counts = churn_measured(reg)
    rows = [dict(change=c, whole_manifest=total if nodes else 0,
                 dependency_scoped=sum(n for n, dep in approvals.values() if dep & nodes),
                 implemented_gate=gate_counts[c])
            for c, nodes in changes.items()]
    write("churn", rows)
    return rows


# ---------------- 10. timing
def timing(reg, audit_ms, n=2000):
    d, s, r, now, _ = case(reg)
    g4 = ReplicatedGate({f"validator-{i}": permit for i in range(4)}, 3)
    out = {}
    for name, fn, k in (("gate", lambda: permit(d, s, r, reg, now), n),
                        ("replicated gate", lambda: g4.decide(d, s, r, reg, now), n // 4)):
        for _ in range(50):
            fn()
        ms = []
        for _ in range(k):
            t = time.perf_counter()
            fn()
            ms.append((time.perf_counter() - t) * 1e3)
        out[name] = ms
    out["audit append"] = audit_ms
    write("timing_raw", [dict(operation=k, index=i, ms=v) for k, ms in out.items() for i, v in enumerate(ms)])
    res = {}
    for k, ms in out.items():
        q = statistics.quantiles(ms, n=4)
        res[k] = dict(n=len(ms), median_ms=round(q[1], 3), q1_ms=round(q[0], 3), q3_ms=round(q[2], 3))
    return res


def main():
    OUT.mkdir(exist_ok=True)
    reg = Registry()
    res = dict(environment=dict(python=platform.python_version(), cryptography=cryptography.__version__,
                                system=f"{platform.system()} {platform.release()}",
                                machine=platform.machine(), cpu=platform.processor()), seed=SEED)
    audit_result, audit_ms = audit(reg)
    # Timing runs before the heavy experiments so that the machine is comparatively idle.
    steps = dict(timing=lambda: timing(reg, audit_ms), conformance=lambda: conformance(reg),
                 generated=lambda: generated(reg), mutation=lambda: mutation(reg), race=lambda: race(reg),
                 replicated_gate=lambda: replicated(reg), parser=parser, inbox=lambda: inbox(reg),
                 vault=vault, audit=lambda: audit_result, quorum=quorum, php_routing=php, churn=lambda: churn(reg),
                 simulation=simulation)
    for name, fn in steps.items():
        t = time.time()
        res[name] = fn()
        print(f"{name}: {time.time() - t:.1f}s", json.dumps(res[name])[:1500], flush=True)
    (OUT / "summary.json").write_text(json.dumps(res, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
