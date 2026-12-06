"""Fast checks of the properties the paper states. Run: python -m pytest -q"""
import json
from pathlib import Path

import jsonschema
import pytest

from experiments import adversary
from experiments.world import FAULTS, NOW, TOLERATED, build, faulty, spec
from fedtrust.canonical import CanonicalError, commitment, same, strict_loads
from fedtrust.gate import CONJUNCT, _checks, permit
from fedtrust.identity import Registry
from fedtrust.runtime import Broker, CaseStore, Gateway, ReplicatedGate

ROOT = Path(__file__).resolve().parent.parent
REG = Registry()


@pytest.mark.parametrize("action", TOLERATED)
@pytest.mark.parametrize("fault", [None, *FAULTS])
def test_action_matrix(action, fault):
    d, s, r = build(faulty([fault] if fault else [], action), REG)
    want = fault is None or fault in TOLERATED[action]
    assert permit(d, s, r, REG, NOW)[0] is want


def test_every_check_is_assigned_to_a_conjunct():
    d, s, r = build(spec(), REG)
    assert {n for n, _ in _checks(d, s, r, REG, NOW)} == set(CONJUNCT)


def test_malformed_input_is_denied():
    d, s, r = build(spec(), REG)
    for bad in (None, {}, {**d, "approvals": None}, {**d, "request": {**d["request"], "revision": 3.0}}):
        assert permit(bad, s, r, REG, NOW)[0] is False


def test_parser_and_types():
    for raw in (b'{"a":1,"a":2}', b'{"a":1.0}', b'{"a":NaN}', b"[" * 100_000):
        with pytest.raises(CanonicalError):
            strict_loads(raw)
    assert not same(True, 1)
    assert commitment(b"1" * 32, "00" * 32) != commitment(b"2" * 32, "00" * 32)


@pytest.mark.parametrize("change", [lambda s: s.update(revision=4), lambda s: s.revoke("human-k")])
def test_guard_blocks_a_release_race(change):
    d, s, r = build(spec(), REG)
    for guarded in (True, False):
        store = CaseStore(s, r)
        gw = Gateway(store, REG, guarded, pause=lambda: change(store))
        assert gw.execute(d, NOW)[0] is not guarded


def test_one_corrupt_gate_cannot_release():
    d, s, r = build(faulty(["audience substitution"]), REG)
    voters = {f"validator-{i}": permit for i in range(4)}
    voters["validator-0"] = lambda *_: (True, [])
    assert not ReplicatedGate(voters, 3).decide(d, s, r, REG, NOW)[0]


def test_broker_refuses_unknown_tools():
    d, s, r = build(spec(), REG)
    b = Broker(Gateway(CaseStore(s, r), REG), "case-1", {})
    assert b.call("publish", {"case": "case-1"}, NOW)[0] == "refused"
    assert b.call("propose_action", {"case": "x"}, NOW)[0] == "refused"
    assert b.call("propose_action", {"case": "case-1", "dossier": None}, NOW)[0] == "denied"
    assert b.call("propose_action", {"case": "case-1", "dossier": d}, NOW)[0] == "executed"


@pytest.mark.parametrize("compromised", [False, True])
def test_simulation_admits_only_legitimate_releases(compromised):
    c, _ = adversary.simulate(permit, 7, 20, compromised=compromised)
    assert c["admitted"] > 0 and c["illegitimate admitted"] == 0 and c["legitimate denied"] == 0


def test_predicate_schema():
    schema = json.loads((ROOT / "schemas/evidence-predicate.schema.json").read_text())
    example = json.loads((ROOT / "schemas/example.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    v = jsonschema.Draft202012Validator(schema)
    v.validate(example)
    for key in schema["required"]:
        assert not v.is_valid({k: x for k, x in example.items() if k != key})
    assert not v.is_valid({**example, "modelConfidence": 1})
    del example["predicate"]["observation"]["fixedBuild"]  # a fixed-build result needs its build
    assert not v.is_valid(example)


def test_origin_organization_is_bound_to_the_signer():
    # The probe of the audit: agent-a (org-a) declares origin org-z and uses org-a's own verifier.
    s = spec()
    s["capsule"]["origin_org"], s["verifiers"][-1]["signer"] = "org-z", "verifier-a"
    d, st, r = build(s, REG)
    assert permit(d, st, r, REG, NOW) == (False, ["origin_binding"])
    s = spec()
    s["origin"], s["capsule"]["origin_org"] = "validator-0", "audit-0"  # a non-agent signs the capsule
    assert "origin_binding" in permit(*build(s, REG), REG, NOW)[1]


def test_approval_takes_effect_at_its_not_before_time():
    s = spec()
    for a in s["approvals"]:
        a["not_before"] = NOW + 1
    d, st, r = build(s, REG)
    assert permit(d, st, r, REG, NOW) == (False, ["approval_window"])
    assert permit(d, st, r, REG, NOW + 1)[0]


def test_failed_fixed_control_blocks_qualified_publication():
    for action in ("publish_qualified", "accept_vulnerability"):
        d, st, r = build(faulty(["patched-control signal"], action), REG)
        assert permit(d, st, r, REG, NOW)[1] == ["controls"]
        assert permit(*build(faulty(["missing fixed control"], action), REG), REG, NOW)[0]


def test_dispute_does_not_block_the_emergency_notice():
    assert permit(*build(faulty(["unresolved dispute"], "emergency_notice"), REG), REG, NOW)[0]
    assert not permit(*build(faulty(["unresolved dispute"], "notify_vendor"), REG), REG, NOW)[0]


def test_gateway_delivers_a_request_once_and_rechecks_time():
    d, s, r = build(spec(), REG)
    gw = Gateway(CaseStore(s, r), REG)
    assert [gw.execute(d, NOW)[0] for _ in range(3)] == [True, False, False]
    late = Gateway(CaseStore(s, r), REG, clock=lambda: 2_001)  # the approvals expire at 2000
    assert late.execute(d, NOW) == (False, ["denied_at_delivery_time"])
    assert Gateway(CaseStore(s, r), REG, guarded=False, clock=lambda: 2_001).execute(d, NOW)[0]


def test_gateway_parses_serialized_dossiers_strictly():
    d, s, r = build(spec(), REG)
    raw = json.dumps(d).encode()
    assert Gateway(CaseStore(s, r), REG).execute(raw, NOW)[0]
    dup = raw[:-1] + b',"request":{}}'
    assert Gateway(CaseStore(s, r), REG).execute(dup, NOW) == (False, ["malformed:parser"])
