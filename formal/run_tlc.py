"""Model-check every configuration and write results/tlc.csv.

Usage: python formal/run_tlc.py path/to/tla2tools.jar
A configuration that breaks a property is rerun once per property, so every broken one is listed.
"""
import csv
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROPS = ["Consent", "Fresh", "Corroborated", "Institutional", "Unrevoked"]
CHECKS = ["bind_rev", "bind_ev", "bind_pol", "bind_act", "bind_aud", "bind_pay", "revocation", "role",
          "unique", "ver_binding", "controls", "origin", "distinct_org", "cna",
          "cur_rev", "cur_ev", "cur_pol"]
ONE, FOUR = '{"g1"}', '{"g1","g2","g3","g4"}'


def conf(drop=(), guarded=True, equivocate=False, gates=ONE, bad="{}", q=1):
    return dict(Drop="{" + ",".join(f'"{d}"' for d in drop) + "}", Guarded=str(guarded).upper(),
                Equivocate=str(equivocate).upper(), Gates=gates, BadGates=bad, Q=q)


CONFIGS = {
    "full": conf(),
    "full, equivocating case service": conf(equivocate=True),
    "unguarded execution": conf(guarded=False),
    "single corrupt gate": conf(bad=ONE),
    "4 gates, 1 corrupt, q=3": conf(gates=FOUR, bad='{"g1"}', q=3, equivocate=True),
    "4 gates, 2 corrupt, q=3": conf(gates=FOUR, bad='{"g1","g2"}', q=3, equivocate=True),
    "4 gates, 3 corrupt, q=3": conf(gates=FOUR, bad='{"g1","g2","g3"}', q=3),
    "4 gates, 1 corrupt, q=3, unguarded": conf(gates=FOUR, bad='{"g1"}', q=3, guarded=False),
    **{f"drop {c}": conf([c]) for c in CHECKS},
    **{f"drop {c}, equivocating case service": conf([c], equivocate=True)
       for c in ("bind_rev", "bind_ev", "ver_binding", "cur_rev", "cur_ev")},
    "drop bind_rev bind_ev": conf(["bind_rev", "bind_ev"]),
    "drop cur_rev cur_ev": conf(["cur_rev", "cur_ev"]),
    "drop bind_pol cur_pol": conf(["bind_pol", "cur_pol"]),
}


def tlc(jar, consts, props):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        cfg = Path(tmp) / "m.cfg"
        cfg.write_text("SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\nCONSTANTS\n"
                       + "".join(f"  {k} = {v}\n" for k, v in consts.items())
                       + "".join(f"INVARIANT {p}\n" for p in props))
        out = subprocess.run(["java", "-XX:+UseParallelGC", "-cp", jar, "tlc2.TLC", "-noGenerateSpecTE",
                              "-workers", "auto", "-metadir", tmp, "-config", str(cfg),
                              str(HERE / "FedTrustCVD.tla")], capture_output=True, text=True).stdout
    bad = re.search(r"Invariant (\w+) is violated", out)
    states = re.findall(r"([\d,]+) states generated.*?([\d,]+) distinct states found", out)
    depth = re.search(r"depth of the complete state graph search is (\d+)", out)
    if not bad and "No error has been found" not in out:
        raise RuntimeError(out[-2000:])
    return dict(violated=bad.group(1) if bad else "",
                distinct=states[-1][1].replace(",", "") if states else "",
                depth=depth.group(1) if depth else "",
                trace=len(re.findall(r"^State \d+:", out, re.M)) if bad else "")


def main(jar):
    rows = []
    for name, consts in CONFIGS.items():
        r = tlc(jar, consts, PROPS)
        broken = [p for p in PROPS if tlc(jar, consts, [p])["violated"]] if r["violated"] else []
        # A run that stops at a violation explores only part of the space, so no count is kept for it.
        rows.append(dict(config=name, broken=" ".join(broken) or "none",
                         distinct_states="" if broken else r["distinct"],
                         depth="" if broken else r["depth"], counterexample_states=r["trace"]))
        print(rows[-1], flush=True)
    vac = tlc(jar, conf(), ["NeverRuns"])
    rows.append(dict(config="vacuity check, NeverRuns must be violated", broken=vac["violated"] or "none",
                     distinct_states="", depth="", counterexample_states=vac["trace"]))
    print(rows[-1])
    out = HERE.parent / "results"
    out.mkdir(exist_ok=True)
    with open(out / "tlc.csv", "w", newline="") as f:
        w = csv.DictWriter(f, rows[0])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main(sys.argv[1])
