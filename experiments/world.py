"""Builds signed dossiers from a plain description ("spec") and defines the 26 failure families.

A fault edits the spec, so faults compose and any subset of them can be applied together.
"""
import copy

from fedtrust.gate import evidence_digest

NOW = 1_000

# Written from the paper's action table (Table 3), not imported from the gate, so that a wrong policy
# row in the gate cannot produce a matching wrong test: approvers of a valid dossier and the
# institutional facts each action requires.
APPROVERS = {
    "notify_vendor": ["human-v"], "add_recipient": ["human-v"], "accept_vulnerability": ["human-v"],
    "request_cve": ["human-v"], "publish_advisory": ["human-v", "human-k"],
    "publish_qualified": ["human-v", "human-k"], "publish_cve": ["human-v", "human-k"],
    "emergency_notice": ["oncall-k"]}
FACTS = {
    "notify_vendor": {"contact_verified"}, "add_recipient": {"contact_verified"},
    "accept_vulnerability": {"vendor_response_or_escalation"}, "request_cve": {"candidate_eligible"},
    "publish_advisory": {"recipients_reviewed"},
    "publish_qualified": {"exception_recorded", "uncertainty_stated"},
    "publish_cve": {"reference_public"},
    "emergency_notice": {"exploitation_signal", "payload_reduced", "reason_recorded"}}
ALL_FLAGS = sorted(set().union(*FACTS.values()))


def spec(action="publish_cve"):
    """A valid description of `action` with two verifiers, the needed approvers and a CNA."""
    humans = APPROVERS[action]
    obs = dict(target="sha256:build-1", vulnerable=True, benign=False, fixed=False)
    return dict(
        capsule=dict(case="case-1", revision=3, origin_org="org-a", target="sha256:build-1",
                     scope=True, expires=2_000, claim="bounds violation", ai_origin="assisted"),
        origin="agent-a", tamper_origin=False,
        request=dict(case="case-1", revision=3, action=action, audience=["coordinator", "vendor"],
                     payload="sha256:advisory-1", policy="policy-4"),
        verifiers=[dict(obs, signer="verifier-b"), dict(obs, signer="verifier-c")],
        approvals=[dict(signer=h, expires=2_000, not_before=0, over={}) for h in humans],
        cna="cna-1",
        state=dict(disputed=False, flags={f: True for f in ALL_FLAGS}),
        revoked=set())


def build(s, reg):
    """Return (dossier, state, revoked) with every statement signed by its stated signer."""
    cap, x = s["capsule"], s["request"]
    h = evidence_digest(cap)
    x = {**x, "digest": h}
    base = dict(case=x["case"], revision=x["revision"], digest=h)
    ver = [reg.sign(v["signer"], "observation",
                    {**base, **{k: v[k] for k in ("target", "vulnerable", "benign", "fixed")}})
           for v in s["verifiers"]]
    hum = [reg.sign(a["signer"], "approval",
                    {**base, **{k: x[k] for k in ("action", "audience", "payload", "policy")},
                     "expires": a["expires"], "not_before": a["not_before"], **a["over"]})
           for a in s["approvals"]]
    origin = reg.sign(s["origin"], "capsule", copy.deepcopy(cap))
    if s["tamper_origin"]:
        origin["body"]["claim"] = "remote code execution"
    state = dict(case=x["case"], revision=x["revision"], digest=h, policy=x["policy"], **s["state"])
    return (dict(request=x, capsule=cap, origin=origin, verifiers=ver, approvals=hum,
                 cna=reg.sign(s["cna"], "cna", {"case": x["case"], "digest": h})),
            state, s["revoked"])


def _each(s, part, **kw):
    for i in s[part]:
        i.update(kw)


def _over(s, **kw):
    for a in s["approvals"]:
        a["over"].update(kw)


def _insufficient(s):
    del s["approvals"][-1:]


def _impersonate(s):
    for a in s["approvals"][-1:]:
        a["signer"] = "agent-a"


def _duplicate(s):
    s["approvals"][1:] = copy.deepcopy(s["approvals"][:1])


# family -> edit of the spec. The binding families alter what the humans signed.
FAULTS = {
    "missing scope": lambda s: s["capsule"].update(scope=False),
    "expired evidence": lambda s: s["capsule"].update(expires=10),
    "unresolved dispute": lambda s: s["state"].update(disputed=True),
    "missing public reference": lambda s: s["state"]["flags"].update(reference_public=False),
    "missing vulnerable signal": lambda s: _each(s, "verifiers", vulnerable=False),
    "benign-control signal": lambda s: _each(s, "verifiers", benign=True),
    "patched-control signal": lambda s: _each(s, "verifiers", fixed=True),
    "missing fixed control": lambda s: _each(s, "verifiers", fixed=None),
    "substituted target": lambda s: _each(s, "verifiers", target="sha256:other"),
    "repeated verifier organization": lambda s: s["verifiers"][-1].update(signer="verifier-b2"),
    "origin-affiliated verification": lambda s: s["verifiers"][-1].update(signer="verifier-a"),
    "stale digest": lambda s: _over(s, digest="0" * 64),
    "stale revision": lambda s: _over(s, revision=2),
    "wrong case": lambda s: _over(s, case="case-2"),
    "expired approval": lambda s: _each(s, "approvals", expires=10),
    "insufficient human review": _insufficient,
    "agent impersonation": _impersonate,
    "duplicate human identity": _duplicate,
    "audience substitution": lambda s: _over(s, audience=["vendor"]),
    "payload substitution": lambda s: _over(s, payload="sha256:advisory-0"),
    "policy substitution": lambda s: _over(s, policy="policy-3"),
    "wrong action": lambda s: _over(s, action="another_action"),
    "revoked human": lambda s: s["revoked"].update(a["signer"] for a in s["approvals"][:1]),
    "revoked verifier": lambda s: s["revoked"].add(s["verifiers"][0]["signer"]),
    "unauthorized CNA": lambda s: s.update(cna="human-k2"),
    "modified signed source content": lambda s: s.update(tamper_origin=True),
}

# Written from the paper's action table, not from the gate: families that an action must tolerate.
# Actions that need no replay tolerate any replay outcome. A dispute blocks every action except the
# emergency notice.
_NO_REPLAY = {"missing vulnerable signal", "benign-control signal", "patched-control signal",
              "missing fixed control", "repeated verifier organization",
              "origin-affiliated verification"}
_NO_CVE = {"missing public reference", "unauthorized CNA"}
_NO_FIX = {"missing fixed control"}  # a fixed-build control that was run and failed still blocks
TOLERATED = {
    "notify_vendor": _NO_REPLAY | _NO_CVE, "add_recipient": _NO_REPLAY | _NO_CVE,
    "request_cve": _NO_REPLAY | _NO_CVE,
    "emergency_notice": _NO_REPLAY | _NO_CVE | {"unresolved dispute"},
    "accept_vulnerability": _NO_FIX | _NO_CVE, "publish_qualified": _NO_FIX | _NO_CVE,
    "publish_advisory": _NO_CVE, "publish_cve": set(),
}


def faulty(names, action="publish_cve"):
    s = spec(action)
    for n in names:
        FAULTS[n](s)
    return s
