-- What the server keeps. No text, no names, no keys that open anything: identifiers, sealed envelopes and their order.
CREATE TABLE IF NOT EXISTS statement(
  account BYTEA NOT NULL, number INT NOT NULL, bytes BYTEA NOT NULL, PRIMARY KEY(account, number));
CREATE TABLE IF NOT EXISTS device(
  id BYTEA PRIMARY KEY, account BYTEA NOT NULL, active BOOLEAN NOT NULL,
  -- The last number given to a welcome for this device. It lives here so that taking the next one locks the row: numbers
  -- come to be seen in order, and the device never confirms one that it could not see yet.
  welcomes BIGINT NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS device_account ON device(account);
CREATE TABLE IF NOT EXISTS key_package(
  hash BYTEA PRIMARY KEY, device BYTEA NOT NULL, bytes BYTEA, n BIGINT GENERATED ALWAYS AS IDENTITY, last_resort BOOLEAN NOT NULL);
-- One that was given keeps its hash and loses its bytes: sent again, it is not taken for a new one.
CREATE INDEX IF NOT EXISTS key_package_free ON key_package(device, n) WHERE bytes IS NOT NULL;
CREATE TABLE IF NOT EXISTS grp(
  id BYTEA PRIMARY KEY, epoch BIGINT NOT NULL, roster_epoch BIGINT NOT NULL, last_seq BIGINT NOT NULL,
  by_name BOOLEAN NOT NULL, opened BYTEA NOT NULL, group_info BYTEA NOT NULL, tree BYTEA NOT NULL, last BYTEA NOT NULL, last_at BIGINT NOT NULL);
-- By days: what expires goes away a whole day at a time, and the disk is given back.
CREATE TABLE IF NOT EXISTS entry(
  day INT NOT NULL, grp BYTEA NOT NULL, seq BIGINT NOT NULL, accepted_at BIGINT NOT NULL, is_commit BOOLEAN NOT NULL,
  id BYTEA NOT NULL, device BYTEA NOT NULL, bytes BYTEA NOT NULL, PRIMARY KEY(grp, seq, day)) PARTITION BY RANGE(day);
CREATE INDEX IF NOT EXISTS entry_name ON entry(grp, device, id);
CREATE TABLE IF NOT EXISTS seat(
  grp BYTEA NOT NULL, device BYTEA NOT NULL, account BYTEA NOT NULL, from_seq BIGINT NOT NULL, until_seq BIGINT,
  PRIMARY KEY(grp, device));
CREATE TABLE IF NOT EXISTS person(account BYTEA NOT NULL, grp BYTEA NOT NULL, PRIMARY KEY(account, grp));
CREATE TABLE IF NOT EXISTS welcome(
  device BYTEA NOT NULL, number BIGINT NOT NULL, grp BYTEA NOT NULL, seq BIGINT NOT NULL, bytes BYTEA NOT NULL,
  tree BYTEA NOT NULL, PRIMARY KEY(device, number));
