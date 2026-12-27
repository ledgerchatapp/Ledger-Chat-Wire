-- To run once on a database that was put back from a copy, before any server uses it.
--
-- The copy has key packages that were given to somebody after it was made. Each one is good once: given again, whoever is
-- let in with it cannot open its welcome. Without them, the reserve one of each device is used, which is always good, and
-- the devices send new ones as they come back.
UPDATE key_package SET bytes = NULL WHERE NOT last_resort;
