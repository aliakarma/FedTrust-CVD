"""The evidence-bound authorization gate: Permit(x, S, R, tau) of the paper.

Every named check belongs to one conjunct (Id, Ev, Ver, Hum, Bind, Cur, Inst). The gate denies on
any failed check and on any malformed input. `skip` removes named checks, for ablation only.
"""
from dataclasses import dataclass

from .canonical import digest, same

CONJUNCT = {
    "origin_signature": "Id", "origin_binding": "Id", "verifier_signature": "Id", "verifier_role": "Id",
    "human_signature": "Id", "human_role": "Id",
    "scope": "Ev", "evidence_expiry": "Ev", "evidence_digest": "Ev",
    "verifier_binding": "Ver", "verifier_target": "Ver", "verifier_count": "Ver",
    "independence": "Ver", "signal": "Ver", "controls": "Ver",
    "human_count": "Hum", "human_unique": "Hum", "approval_expiry": "Hum",
    "approval_window": "Hum",
    "bind_case": "Bind", "bind_revision": "Bind", "bind_digest": "Bind", "bind_action": "Bind",
    "bind_audience": "Bind", "bind_payload": "Bind", "bind_policy": "Bind",
    "current_case": "Cur", "current_revision": "Cur", "current_digest": "Cur",
    "current_policy": "Cur", "dispute": "Cur", "revocation": "Cur",
    "cna": "Inst", "institutional": "Inst",
}
BIND_FIELDS = {"bind_case": "case", "bind_revision": "revision", "bind_digest": "digest",
               "bind_action": "action", "bind_audience": "audience",
               "bind_payload": "payload", "bind_policy": "policy"}


@dataclass(frozen=True)
class Policy:
    verifiers: int          # distinct non-origin verifier organizations
    humans: int             # approvers from distinct organizations
    roles: tuple = ("human",)
    signal: bool = False    # vulnerable-build signal required in every replay run
    controls: int = 0       # 0 none, 1 benign control and no failed fixed-build control, 2 D_i
    cna: bool = False       # CNA-role statement required
    flags: tuple = ()       # institutional facts recorded in the case state
    dispute_blocks: bool = True  # an open dispute blocks the action


# One row per action in the paper's action table, plus the recorded-exception path.
POLICIES = {
    "notify_vendor": Policy(0, 1, flags=("contact_verified",)),
    "add_recipient": Policy(0, 1, flags=("contact_verified",)),
    "accept_vulnerability": Policy(1, 1, signal=True, controls=1,
                                   flags=("vendor_response_or_escalation",)),
    "request_cve": Policy(0, 1, flags=("candidate_eligible",)),
    "publish_advisory": Policy(2, 2, signal=True, controls=2, flags=("recipients_reviewed",)),
    "publish_qualified": Policy(1, 2, signal=True, controls=1,
                                flags=("exception_recorded", "uncertainty_stated")),
    "publish_cve": Policy(2, 2, signal=True, controls=2, cna=True, flags=("reference_public",)),
    "emergency_notice": Policy(0, 1, roles=("oncall",),
                               flags=("exploitation_signal", "payload_reduced", "reason_recorded"),
                               dispute_blocks=False),
}


def evidence_digest(capsule):
    return digest("CVD:capsule", capsule)


def permit(dossier, state, revoked, registry, now, skip=frozenset()):
    """Return (allowed, names of failed checks)."""
    try:
        failed = [n for n, ok in _checks(dossier, state, revoked, registry, now)
                  if n not in skip and not ok]
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
        return False, [f"malformed:{type(e).__name__}"]
    return not failed, failed


def _checks(d, S, R, reg, now):
    x, cap = d["request"], d["capsule"]
    origin, vers, hums, cna = d["origin"], d["verifiers"], d["approvals"], d["cna"]
    pol = POLICIES[x["action"]]
    if any(type(t) is not int for t in [cap["expires"], now]
           + [a["body"][k] for a in hums for k in ("expires", "not_before")]):
        raise TypeError("time must be an integer")

    # Id: the declared origin organization must be the registered organization of the agent that signed
    yield "origin_signature", reg.verify(origin, "capsule") and same(origin["body"], cap)
    yield "origin_binding", (reg.role(origin["signer"]) == "agent"
                             and reg.org(origin["signer"]) == cap["origin_org"])
    yield "verifier_signature", all(reg.verify(v, "observation") for v in vers)
    yield "verifier_role", all(reg.role(v["signer"]) == "verifier" for v in vers)
    yield "human_signature", all(reg.verify(a, "approval") for a in hums)
    yield "human_role", all(reg.role(a["signer"]) in pol.roles for a in hums)

    # Ev
    yield "scope", cap["scope"] is True
    yield "evidence_expiry", now <= cap["expires"]
    yield "evidence_digest", same(x["digest"], evidence_digest(cap))

    # Ver: for an action that requires replay, every supplied observation must satisfy its policy
    yield "verifier_binding", all(same([v["body"][k] for k in ("case", "revision", "digest")],
                                       [x[k] for k in ("case", "revision", "digest")]) for v in vers)
    yield "verifier_target", all(same(v["body"]["target"], cap["target"]) for v in vers)
    yield "verifier_count", len(vers) >= pol.verifiers
    if pol.verifiers:
        orgs = [reg.org(v["signer"]) for v in vers]
        yield "independence", cap["origin_org"] not in orgs and len(set(orgs)) == len(orgs)
    if pol.signal:
        yield "signal", all(v["body"]["vulnerable"] is True for v in vers)
    if pol.controls:
        # None means the control was not run, which is not a negative result. A fixed-build control
        # that was run and still shows the signal blocks every action that requires controls.
        yield "controls", all(v["body"]["benign"] is False
                              and (v["body"]["fixed"] is False if pol.controls >= 2
                                   else v["body"]["fixed"] is not True) for v in vers)

    # Hum
    yield "human_count", len(hums) >= pol.humans
    yield "human_unique", (len({a["signer"] for a in hums}) == len(hums)
                           and len({reg.org(a["signer"]) for a in hums}) >= min(pol.humans, len(hums)))
    yield "approval_expiry", all(now <= a["body"]["expires"] for a in hums)
    yield "approval_window", all(a["body"]["not_before"] <= now for a in hums)  # embargo end

    # Bind
    for name, field in BIND_FIELDS.items():
        yield name, all(same(a["body"][field], x[field]) for a in hums)

    # Cur: revocation counts only signers whose statement the action relies on
    for field in ("case", "revision", "digest", "policy"):
        yield f"current_{field}", same(x[field], S[field])
    yield "dispute", S["disputed"] is False or not pol.dispute_blocks
    signers = {s["signer"] for s in [origin, *vers, *hums] + ([cna] if pol.cna and cna else [])}
    yield "revocation", not signers & set(R)

    # Inst
    if pol.cna:
        yield "cna", (cna is not None and reg.verify(cna, "cna") and reg.role(cna["signer"]) == "cna"
                      and same([cna["body"]["case"], cna["body"]["digest"]], [x["case"], x["digest"]]))
    yield "institutional", all(S["flags"].get(f) is True for f in pol.flags)
