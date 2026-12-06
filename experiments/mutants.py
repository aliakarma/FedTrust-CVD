"""Mutation testing of fedtrust/gate.py: how many seeded gate defects does each test suite detect?"""
import ast
import copy
import types
from pathlib import Path

import fedtrust.gate as gate

SRC = Path(gate.__file__).read_text(encoding="utf-8")
SWAP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE,
        ast.GtE: ast.Gt, ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In,
        ast.And: ast.Or, ast.Or: ast.And}


def _edits(node):
    """Yield (description, in-place edit) for one AST node."""
    if isinstance(node, ast.Yield) and isinstance(node.value, ast.Tuple):
        name = ast.unparse(node.value.elts[0])

        def drop(n):
            n.value.elts[1] = ast.Constant(True)
        yield f"drop check {name}", drop
    if isinstance(node, ast.Compare):
        for i, op in enumerate(node.ops):
            new = SWAP[type(op)]
            yield f"{type(op).__name__}->{new.__name__}: {ast.unparse(node)[:70]}", \
                lambda n, i=i, new=new: n.ops.__setitem__(i, new())
    if isinstance(node, ast.BoolOp):
        new = SWAP[type(node.op)]
        yield f"{type(node.op).__name__}->{new.__name__}: {ast.unparse(node)[:70]}", \
            lambda n, new=new: setattr(n, "op", new())
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        yield f"remove not: {ast.unparse(node)[:70]}", \
            lambda n: (setattr(n, "op", ast.Not()),
                       setattr(n, "operand", ast.UnaryOp(ast.Not(), n.operand)))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "all":
        yield f"all->any: {ast.unparse(node)[:70]}", lambda n: setattr(n.func, "id", "any")
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Policy":
        for i, a in enumerate(node.args):
            if isinstance(a, ast.Constant) and a.value > 0:
                yield f"threshold {a.value}->{a.value - 1}: {ast.unparse(node)[:60]}", \
                    lambda n, i=i: n.args.__setitem__(i, ast.Constant(n.args[i].value - 1))
        for k in node.keywords:
            if k.arg != "roles":
                empty = ast.Tuple([], ast.Load()) if k.arg == "flags" else ast.Constant(0)
                yield f"clear {k.arg}: {ast.unparse(node)[:60]}", \
                    lambda n, a=k.arg, e=empty: [setattr(q, "value", e) for q in n.keywords if q.arg == a]


def mutants():
    tree = ast.parse(SRC)
    roots = [i for i, n in enumerate(tree.body)
             if isinstance(n, ast.FunctionDef) and n.name in ("permit", "_checks")
             or isinstance(n, ast.Assign) and n.targets[0].id == "POLICIES"]
    for r in roots:
        for k, node in enumerate(ast.walk(tree.body[r])):
            for desc, edit in _edits(node):
                t = copy.deepcopy(tree)
                edit(list(ast.walk(t.body[r]))[k])
                yield f"line {node.lineno}: {desc}", _load(t)


def _load(tree):
    mod = types.ModuleType("fedtrust.gate_mutant")
    mod.__package__ = "fedtrust"
    import sys
    sys.modules["fedtrust.gate_mutant"] = mod  # dataclasses look the module up by name
    exec(compile(ast.fix_missing_locations(tree), "gate_mutant", "exec"), mod.__dict__)
    return mod.permit


def killed(permit, suite, registry):
    """A suite is a list of (dossier, state, revoked, now, expected verdict)."""
    for d, s, r, now, want in suite:
        try:
            got = permit(d, s, r, registry, now)[0]
        except Exception:  # noqa: BLE001  any escaping exception is a detected defect
            return True
        if got != want:
            return True
    return False
