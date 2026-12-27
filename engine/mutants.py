#!/usr/bin/env python3
"""Breaks the engine on purpose, one piece at a time, and checks that the simulator notices.

A simulator that finds nothing may be one that looks at nothing. Each entry removes one protection; if no law breaks
in the given number of seeds, this script fails. It works on a copy and leaves the repository as it was.

    python3 mutants.py [seeds] [steps]
"""
import pathlib, shutil, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
SEEDS, STEPS = (sys.argv + ["400", "900"][len(sys.argv) - 1:])[1:3]
CORE, SERVER = "crates/wire-core/src", "crates/wire-server/src"
MUTANTS = [
    ("the cursor moves apart from what was read", f"{CORE}/group.rs",
     'db.execute("UPDATE grp SET cursor = ?1 WHERE id = ?2", params![e.seq, id.0])?;\n        if e.is_commit',
     'db.execute("UPDATE grp SET cursor = ?1 WHERE id = ?2", params![e.seq, id.0])?;\n        db.execute_batch("COMMIT; BEGIN")?;\n        if e.is_commit'),
    ("after a failed write it trusts its memory", f"{CORE}/engine.rs", "self.tools.live.clear();", ""),
    ("a half undone step is read as true", f"{CORE}/engine.rs", "if !db.is_autocommit() {", "if false {"),
    ("a message is closed again every time", f"{CORE}/group.rs", "Some(s) => s,\n                None => {", "Some(_) | None => {"),
    ("news that comes with a question on its way is forgotten", f"{CORE}/engine.rs",
     "self.now = std::mem::take(&mut self.again);", "self.now = false; self.again = false;"),
    ("a welcome is read before knowing if it is already in", f"{CORE}/engine.rs",
     "for state in [State::Opening, State::Joining] {", "for state in [State::Opening] {"),
    ("nobody takes out a device that left its account", f"{CORE}/group.rs", "want(db, id, &Intent::TakeOut(s.clone()), 0)?;", "let _ = s;"),
    ("the server takes what was closed before people changed", f"{SERVER}/lib.rs", "epoch < row.roster_epoch || ", ""),
    ("the server does not remember what it took", f"{SERVER}/lib.rs",
     "Some((seq, by)) if by == me.device => {", "Some((_, by)) if by == me.device && false => { let seq = 0;"),
    ("the server lets a device in twice", f"{SERVER}/lib.rs", "&& tx.has_welcome(me.device, c.group)?", "&& false"),
    ("a commit of an older epoch is taken", f"{SERVER}/lib.rs", "if message.epoch().as_u64() < row.epoch {", "if false {"),
    ("the other devices are not told of a new group", f"{SERVER}/lib.rs", "notices.push((d, Push::Group(GroupHead { group: row.id, last_seq: row.last_seq })));", ""),
]

def main():
    missed = []
    with tempfile.TemporaryDirectory() as t:
        copy = pathlib.Path(t) / "engine"
        shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("target"))
        target = HERE / "target" / "mutants"
        for name, file, old, new in [("nothing at all", MUTANTS[0][1], "", "")] + MUTANTS:
            path = copy / file
            good = path.read_text()
            if old and good.count(old) != 1:
                sys.exit(f"«{name}» no longer fits {file}: found {good.count(old)} times")
            path.write_text(good.replace(old, new) if old else good)
            # Cargo goes by dates, and a file put back can look older than what was built from it.
            for f in (copy / "crates").rglob("*.rs"):
                f.touch()
            build = subprocess.run(["cargo", "build", "-q", "--release", "-p", "wire-sim", "--target-dir", target], cwd=copy, capture_output=True, text=True)
            if build.returncode:
                sys.exit(f"«{name}» does not compile:\n{build.stderr[-1500:]}")
            run = subprocess.run([target / "release/wire-sim", "1", SEEDS, STEPS], capture_output=True, text=True)
            seen = next((l for l in run.stdout.splitlines() if l.startswith("seed ")), "")
            if not old:
                if run.returncode:
                    sys.exit(f"with nothing broken it already fails: {seen}")
                continue
            print(f"{'seen  ' if run.returncode else 'MISSED'} {name}: {seen[:110]}", flush=True)
            if not run.returncode:
                missed.append(name)
            path.write_text(good)
    sys.exit(1 if missed else 0)

main()
