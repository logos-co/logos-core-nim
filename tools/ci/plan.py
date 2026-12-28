#!/usr/bin/env python3
"""Which jobs a CI run has (.github/workflows/ci.yml's `plan` job), from .github/ci-matrix.json.

Each row there is one kind of job, cut into `of` shards, in exactly one level: `push` runs for every
push and pull request, `nightly` at night on master's newest commit, and `full` is both. The workflow
takes its matrices from here, and its last job, `complete (<level>)`, asks here whether every kind of
job that was planned ended well: a job that GitHub skipped is no success.

    plan.py plan <push|nightly|full|none> [kind|all] [group]
                               `level=<level>` (`part` when a kind or group narrows it) and one line
                               per kind of job, `<kind>=<json>`
    plan.py verdict <needs.json>               exit 1 unless all that was planned ended with success
    plan.py --self-test
"""
import json
import pathlib
import sys

KINDS = ("nix", "nimble", "windows")
LEVELS = ("push", "nightly")
FIELDS = {"level", "os", "group", "of", "minutes"}


def load():
    root = pathlib.Path(__file__).resolve().parents[2]
    return json.loads((root / ".github" / "ci-matrix.json").read_text())


def faults(table):
    """What is wrong with the table, in words; empty for a good one."""
    out = [f"no kind of job is called {k}" for k in table if k not in KINDS]
    out += [f"{k} is missing" for k in KINDS if not table.get(k)]
    for kind in KINDS:
        seen = set()
        for row in table.get(kind, []):
            if set(row) != FIELDS:
                out.append(f"{kind}: a row has the fields {sorted(row)}")
                continue
            if row["level"] not in LEVELS:
                out.append(f"{kind}: no level is called {row['level']}")
            if row["of"] < 1 or not 0 < row["minutes"] <= 360:
                out.append(f"{kind}: {row['os']} {row['group']}: {row['of']} shards, {row['minutes']} minutes")
            if (row["os"], row["group"]) in seen:
                out.append(f"{kind}: {row['os']} {row['group']} stands there twice")
            seen.add((row["os"], row["group"]))
    return out


def plan(table, level, only="all", group=""):
    """The jobs of each kind: every shard of every row of the level, and of the kind and group if named."""
    if level == "none":
        return {kind: [] for kind in KINDS}
    if level not in (*LEVELS, "full") or only not in ("all", *KINDS):
        raise ValueError(f"no level is called {level}, or no kind of job {only}")
    jobs = {
        kind: [
            {"os": r["os"], "group": r["group"], "shard": i, "of": r["of"], "minutes": r["minutes"]}
            for r in table[kind]
            if level in ("full", r["level"]) and only in ("all", kind) and group in ("", r["group"])
            for i in range(1, r["of"] + 1)
        ]
        for kind in KINDS
    }
    if not any(jobs.values()):
        raise ValueError(f"no job of level {level} is of the kind {only} and in the group {group or 'any'}")
    return jobs


def verdict(needs):
    """What did not end well, from the workflow's `needs` as JSON: the plan, and each kind of job."""
    if needs.get("plan", {}).get("result") != "success":
        return ["the plan itself did not end well"]
    planned = needs["plan"]["outputs"]
    bad = []
    for kind in KINDS:
        jobs, result = json.loads(planned[kind]), needs[kind]["result"]
        want = "success" if jobs else "skipped"
        if result != want:
            bad.append(f"{kind}: {len(jobs)} jobs planned, the result is {result}")
    return bad


def self_test():
    table = load()
    assert not faults(table), faults(table)
    key = lambda kind, j: (kind, j["os"], j["group"], j["shard"])
    of = {lv: [key(k, j) for k, js in plan(table, lv).items() for j in js] for lv in (*LEVELS, "full")}
    assert sorted(of["push"] + of["nightly"]) == sorted(of["full"]) and len(set(of["full"])) == len(of["full"])
    assert {j["group"] for js in plan(table, "full", "all", "tsan").values() for j in js} == {"tsan"}
    assert plan(table, "full", "windows")["nix"] == [] and not any(plan(table, "none").values())
    for bad in (("weekly",), ("push", "all", "tsan"), ("full", "all", "none"), ("full", "macos")):
        try:
            plan(table, *bad)
        except ValueError:
            continue
        raise AssertionError(bad)
    row = dict(table["nix"][0])
    for change in ({"level": "later"}, {"of": 0}, {"minutes": 400}):
        assert faults({**table, "nix": [{**row, **change}]}), change
    assert faults({**table, "nix": [row, row]}) and faults({**table, "nix": []}) and faults({**table, "mac": [row]})
    good = {"plan": {"result": "success", "outputs": {"nix": "[1]", "nimble": "[1]", "windows": "[]"}},
            "nix": {"result": "success"}, "nimble": {"result": "success"}, "windows": {"result": "skipped"}}
    assert verdict(good) == []
    for kind, result in (("nix", "skipped"), ("nix", "failure"), ("nimble", "cancelled"), ("windows", "success"),
                         ("plan", "failure"), ("plan", "skipped")):
        assert verdict({**good, kind: {**good[kind], "result": result}}), (kind, result)
    print(f"plan.py: {len(of['push'])} jobs for a push, {len(of['nightly'])} at night")


def main(args):
    if args == ["--self-test"]:
        self_test()
    elif 2 <= len(args) <= 4 and args[0] == "plan":
        table = load()
        if faults(table):
            sys.exit("\n".join(faults(table)))
        jobs_of = plan(table, *args[1:])
        narrowed = args[2:] not in ([], ["all"], ["all", ""])
        print(f"level={'part' if narrowed else args[1]}")
        for kind, jobs in jobs_of.items():
            print(f"{kind}={json.dumps(jobs, separators=(',', ':'))}")
    elif len(args) == 2 and args[0] == "verdict":
        bad = verdict(json.loads(pathlib.Path(args[1]).read_text()))
        if bad:
            sys.exit("\n".join(bad))
        print("everything that was planned ended well")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
