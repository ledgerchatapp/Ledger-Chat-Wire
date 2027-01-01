-- To run once on a database that was put back from a copy, before any server uses it.
--
-- The copy has key packages that were given to somebody after it was made. Each one is good once: given again, whoever is
-- let in with it cannot open its welcome. Without them, the reserve one of each device is used, which is always good, and
-- the devices send new ones as they come back.
UPDATE key_package SET bytes = NULL WHERE NOT last_resort;

-- The log of accounts begins again. Whoever saw entries that the copy does not have would take the old one, going on from
-- there, for a second history, and rightly so. With a new beginning every device sees that the server was put back, says so
-- once, and tells again what the copy lost.
-- A copy of a server from before there was a log has none of this, and is good too.
DO $$
BEGIN
  IF to_regclass('account_log') IS NOT NULL THEN
    DELETE FROM log_entry;
    DELETE FROM log_run;
    DELETE FROM log_node;
    UPDATE account_log SET era = 0, size = 0, last = NULL;
  END IF;
END
$$;
