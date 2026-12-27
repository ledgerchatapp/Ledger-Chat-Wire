#!/usr/bin/env bash
# Copies the database of the messages, puts the copy in an empty one, compares both and says how long it took.
#
#   FROM="postgres://…/wire" INTO="postgres://…/an_empty_one" infra/wire/restore-drill.sh
#
# With WRITING=yes it can run while people write: then it checks that the copy is whole by itself.
# INTO has to be empty: the script stops if it finds a table. It never writes in FROM.
# A copy has envelopes that nobody can open without a device, but it does say which account is in which group: keep it
# as the database itself, and delete it when the drill is over. This script deletes its own.
set -euo pipefail
: "${FROM:?the database to copy}" "${INTO:?an empty database}"
[ "$FROM" != "$INTO" ] || { echo "FROM and INTO are the same database" >&2; exit 1; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
one() { psql "$1" -XAtqc "$2"; }
[ "$(one "$INTO" "SELECT count(*) FROM pg_class WHERE relkind IN ('r','p') AND relnamespace = 'public'::regnamespace")" = 0 ] \
  || { echo "INTO is not empty" >&2; exit 1; }

# Each table in a line: its name, its rows, and one digest of all of them whatever their order.
print_tables() {
  one "$1" "SELECT relname FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace ORDER BY 1" | while read -r t; do
    echo "$t $(one "$1" "SELECT count(*) || ' ' || coalesce(md5(string_agg(h, '' ORDER BY h)), '-') FROM (SELECT md5(x::text) h FROM \"$t\" x) s")"
  done
}

s=$SECONDS
# One moment of the database, also while people write: pg_dump reads it all in one snapshot.
pg_dump "$FROM" --format=custom --no-owner --no-acl --file="$work/copy"
copied=$((SECONDS - s)); s=$SECONDS
pg_restore --exit-on-error --single-transaction --no-owner --no-acl -d "$INTO" "$work/copy"
restored=$((SECONDS - s))

if [ "${WRITING:-no}" = yes ]; then
  bad=$(one "$INTO" "SELECT count(*) FROM grp g JOIN (SELECT grp, max(seq) m FROM entry GROUP BY 1) e ON e.grp = g.id WHERE g.last_seq <> e.m")
  [ "$bad" = 0 ] || { echo "FAILED: $bad groups whose number is not the one of their last entry" >&2; exit 1; }
  what="whole by itself"
else
  diff <(print_tables "$FROM") <(print_tables "$INTO") || { echo "FAILED: the copy is not the same" >&2; exit 1; }
  what="the same on both sides"
fi
echo "copy ${copied}s, restore ${restored}s, $(du -h "$work/copy" | cut -f1), $(one "$INTO" "SELECT count(*) || ' groups, ' || (SELECT count(*) FROM entry) || ' entries, ' || (SELECT count(*) FROM device) || ' devices' FROM grp"): $what"
