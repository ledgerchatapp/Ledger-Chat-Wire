#!/usr/bin/env python3
"""Breaks the engine on purpose, one piece at a time, and checks that the simulator notices.

A simulator that finds nothing may be one that looks at nothing. Each entry removes one protection; if no law breaks
in the given number of seeds, and no test fails either, this script fails. It works on a copy and leaves the repository as it was.

    python3 mutants.py [seeds] [steps] [part of a name]
"""
import pathlib, shutil, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
SEEDS, STEPS = (sys.argv + ["400", "900"][len(sys.argv) - 1:])[1:3]
ONLY = sys.argv[3] if len(sys.argv) > 3 else ""
CORE, SERVER = "crates/wire-core/src", "crates/wire-server/src"
MUTANTS = [
    ("the cursor moves apart from what was read", f"{CORE}/group.rs",
     "db::took(db, id, e.seq, e.id, e.accepted_at)?;\n        if e.is_commit",
     'db::took(db, id, e.seq, e.id, e.accepted_at)?;\n        db.execute_batch("COMMIT; BEGIN")?;\n        if e.is_commit'),
    ("after a failed write it trusts its memory", f"{CORE}/engine.rs", "self.tools.live.clear();", ""),
    ("a disk that does not answer is taken for a key that is missing", f"{CORE}/group.rs",
     "if matches!(e, ProcessMessageError::InvalidCommit(StageCommitError::MissingDecryptionKey))", "if false"),
    ("a half undone step is read as true", f"{CORE}/engine.rs", "if !db.is_autocommit() {", "if false {"),
    ("a message is closed again every time", f"{CORE}/group.rs", "Some(s) => s,\n                None => {", "Some(_) | None => {"),
    ("news that comes with a question on its way is forgotten", f"{CORE}/engine.rs",
     "self.now = std::mem::take(&mut self.again);", "self.now = false; self.again = false;"),
    ("a welcome is read before knowing if it is already in", f"{CORE}/engine.rs",
     "for state in [State::Opening, State::Joining] {", "for state in [State::Opening] {"),
    ("whoever copies an envelope puts its author out", f"{CORE}/group.rs", "OwnPrivateMessage if e.yours =>", "OwnPrivateMessage if e.yours || !e.yours =>"),
    ("nobody takes out a device that left its account", f"{CORE}/group.rs", "want(db, id, &Intent::TakeOut(s.clone()), 0)?;", "let _ = s;"),
    ("the server takes what was closed before people changed", f"{SERVER}/lib.rs", "epoch < row.roster_epoch || ", ""),
    ("the server does not remember what it took", f"{SERVER}/lib.rs",
     "if let Some(seq) = tx.find(p.group, me.device, m.id)? {", "if let (Some(seq), false) = (tx.find(p.group, me.device, m.id)?, true) {"),
    ("the server lets a device in twice", f"{SERVER}/lib.rs", "&& tx.has_welcome(me.device, c.group)?", "&& false"),
    ("a commit of an older epoch is taken", f"{SERVER}/lib.rs", "e if e < row.epoch => return Err(Refusal::EpochMoved.into()),", ""),
    ("copy: a server that went back is not noticed", f"{CORE}/engine.rs",
     "if g.head.last_seq < r.cursor || g.head.last_seq == r.cursor && other {", "if other && false {"),
    ("copy: what the server lost is not said again", f"{CORE}/group.rs", "q.query_map(params![id.0, me, lost], content)?", "q.query_map(params![id.0, me, i64::MAX], content)?"),
    ("copy: it speaks in front of somebody it saw go", f"{CORE}/group.rs", "if !Self::not_out_yet(db, id, &b, all)?.is_empty() {", "if false {"),
    ("copy: the server is not told again who is out", f"{CORE}/engine.rs", "self.ask.retell = db::revocations(clean(&self.db)?)?.into_values().collect();", ""),
    ("copy: another group with the same name passes for the one that was lost", f"{SERVER}/lib.rs", "r.opened == opened", "r.opened.len() == opened.len()"),
    ("copy: a welcome gets a number that was already confirmed", f"{SERVER}/mem.rs", "now_ms.max(self.welcome_number + 1)", "self.welcome_number + 1"),
    ("copy: a device that was not let in does not follow another one of its person", f"{CORE}/engine.rs",
     "Some(r) if r.state == State::Out && r.cursor == 0 => self.ask.groups.raise(),", ""),
    ("copy: a chat that is lost while a device comes into it is lost for good", f"{CORE}/engine.rs",
     "Refusal::WelcomeWaiting | Refusal::WentBack | Refusal::NotFound,", "Refusal::WelcomeWaiting | Refusal::WentBack,"),
    ("copy: nobody with an invitation looks for the channel again", f"{CORE}/engine.rs", "|| t.look_again(db, *g, now_ms)?", ""),
    ("the owner of a channel can be taken out of it by mistake", "crates/wire-policy/src/lib.rs", "self.kind != Kind::Channel || !self.is_owner(a)", "self.kind != Kind::Channel || a.0.len() > 1"),
    ("the other devices are not told of a new group", f"{SERVER}/lib.rs", "notices.push((d, Push::Group(GroupHead { group: row.id, last_seq: row.last_seq })));", ""),
    ("log: a chain that is not the one in the log is believed", "crates/wire-log/src/watch.rs", "if says != given {", "if false && says != given {"),
    ("log: a log that is not the one of before is followed", "crates/wire-log/src/watch.rs", "if !verify_since(s.size, &s.root, h.size, &h.root, &p.since.0) {", "if false {"),
    ("log: anybody signs it", "crates/wire-log/src/watch.rs", "if !h.is_signed_by(&self.key) {", "if false {"),
    ("log: two histories pass for one", "crates/wire-log/src/watch.rs", "true => Compared::Two,", "true => Compared::One,"),
    ("log: the keys of any device are good", f"{CORE}/log.rs", "offered.retain(|o| good.contains(&o.device));", "let _ = good;"),
    ("log: it writes before looking up who came in", f"{CORE}/group.rs", "if self.log.is_some() && db.query_row(q, [&id.0], |r| r.get(0))? {", "if db.query_row::<bool, _, _>(q, [&id.0], |r| r.get(0))? && false {"),
    ("log: what was taken back is not noticed", f"{CORE}/log.rs", "e == era && !still_there(n, &h)", "e == era && !still_there(n, &h) && n > 1_000"),
    ("log: what a copy lost is not told again", f"{CORE}/log.rs", "self.ask.retell.extend(known.iter().skip(p.chain.0.len()).rev().cloned());", ""),
    ("log: nobody says what they saw", f"{CORE}/log.rs", "write(db, t, group, KIND_LOG, &seen, now_ms).map(|_| ())", "let _ = seen; Ok(())"),
    ("log: what others saw is taken from anybody", f"{CORE}/log.rs", "is_ok_and(|h| h.is_signed_by(&key))", "is_ok_and(|h| key.len() == 32 && h.size > 0)"),
    ("log: the server keeps a statement and does not write it down", f"{SERVER}/lib.rs", "for c in tx.not_logged(account)? {", "for c in tx.not_logged(account)?.into_iter().skip(1) {"),
    ("log: it goes on after a copy as if nothing had happened", f"{SERVER}/mem.rs", "(self.book, self.pieces, self.records) = (None, Memory::default(), Vec::new());", ""),
]

def main():
    missed = []
    with tempfile.TemporaryDirectory() as t:
        copy = pathlib.Path(t) / "engine"
        shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("target"))
        target = HERE / "target" / "mutants"
        for name, file, old, new in [("nothing at all", MUTANTS[0][1], "", "")] + [m for m in MUTANTS if ONLY in m[0]]:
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
            by_a_test = ""
            if not run.returncode:
                # Bad luck did not get there in these seeds. There may be a test that goes straight to it.
                # Those that stop the disk at every place take minutes, so they are for what the others do not see.
                for which in (["-p", "wire-log", "--test", "attacks", "--test", "log"], ["--test", "stops"]):
                    tests = subprocess.run(["cargo", "test", "-q", "--release", "-p", "wire-sim", *which, "--target-dir", target], cwd=copy, capture_output=True, text=True)
                    by_a_test = next((l for l in tests.stdout.splitlines() if l.startswith("test ") and "FAILED" in l), "failed" if tests.returncode else "")
                    if by_a_test:
                        break
            print(f"{'seen  ' if run.returncode or by_a_test else 'MISSED'} {name}: {(seen or by_a_test)[:110]}", flush=True)
            if not run.returncode and not by_a_test:
                missed.append(name)
            path.write_text(good)
    sys.exit(1 if missed else 0)

main()
