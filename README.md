# FedTrust-CVD

Research artifact, formal model and experiments for
*FedTrust-CVD: Evidence-Bound Authorization of Disclosure Actions for AI-Assisted Vulnerability Findings*.
Release v1.0.0 matches the paper.

The gate permits a disclosure action only when signed evidence, independent replay, human approval, audience,
payload, policy and institutional authority all refer to the same current case revision. It runs locally, calls no
model, contacts no vulnerability service and contains no exploit code.

## Run

```
pip install -r requirements.txt     # the paper used Python 3.13.7
python -m pytest -q                 # seconds
python -m experiments.run_all       # all local experiments, writes results/ (about 7 minutes)
python formal/run_tlc.py path/to/tla2tools.jar    # model checking, needs Java; the paper used TLC 2026.11.06 on Java 22
```

`tla2tools.jar` is available from the [TLA+ releases](https://github.com/tlaplus/tlaplus/releases).

## Layout

| Path | Content |
|---|---|
| `fedtrust/gate.py` | The gate `Permit(x, S, R, tau)`, 34 named checks, and the policy of each action |
| `fedtrust/canonical.py`, `identity.py` | Strict JSON, digests, Ed25519 statements |
| `fedtrust/runtime.py` | Version-guarded gateway, replicated gate, AI tool broker |
| `fedtrust/services.py` | Inbox, AES-GCM evidence encryption, audit log, routing |
| `formal/FedTrustCVD.tla` | TLA+ model of the release path and its five properties |
| `experiments/` | Failure families, adversarial simulation, gate mutation testing, `run_all.py` |
| `schemas/` | JSON Schema of the vulnerability-evidence predicate, with an example |
| `results/` | Outputs of the runs reported in the paper |
| `docs/` | Protocol for a practitioner walkthrough and metrics for an operational study, neither run |

## What is and is not reproducible

Verdict counts, state counts and simulation counts repeat exactly. Keys and signatures are fresh in each run.
Timings and the thread-race counts in `results/summary.json` depend on the machine.

## Limits

This is research code, not a disclosure service. Replay state is in memory, revocation is an input, the audit log is
four local objects, and no network protocol is implemented. The comparison gates in `experiments/adversary.py`
implement the checks that a class of mechanism defines. They are not the products of that class.

## License

MIT
