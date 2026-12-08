import { openStore } from '../db.js';
import { insist, stable, timestamp } from '../contract.js';

const schema = `
  CREATE TABLE control (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    authority TEXT NOT NULL,
    topology TEXT NOT NULL,
    topology_hash TEXT NOT NULL,
    original_policy TEXT NOT NULL,
    accepted_policy TEXT NOT NULL,
    last_time INTEGER NOT NULL,
    active TEXT
  ) STRICT;
  CREATE TABLE edges (
    id TEXT PRIMARY KEY,
    sequence INTEGER NOT NULL,
    hash TEXT NOT NULL
  ) STRICT;
  CREATE TABLE plans (
    id TEXT PRIMARY KEY,
    review TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    base_hash TEXT NOT NULL,
    state TEXT NOT NULL,
    created INTEGER NOT NULL,
    updated INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE commands (
    plan TEXT NOT NULL REFERENCES plans(id),
    phase TEXT NOT NULL,
    gateway TEXT NOT NULL REFERENCES edges(id),
    sequence INTEGER NOT NULL,
    hash TEXT NOT NULL,
    prior TEXT NOT NULL,
    body TEXT NOT NULL,
    sent INTEGER NOT NULL,
    receipt TEXT,
    received INTEGER,
    PRIMARY KEY(plan,phase,gateway),
    UNIQUE(gateway,sequence)
  ) STRICT;
  CREATE TABLE events (
    ordinal INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    plan TEXT REFERENCES plans(id),
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
  ) STRICT;
  CREATE INDEX plan_events ON events(plan,ordinal);
  CREATE TABLE inspections (
    challenge TEXT PRIMARY KEY,
    gateway TEXT NOT NULL REFERENCES edges(id),
    sequence INTEGER NOT NULL,
    hash TEXT NOT NULL,
    opened INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    observed INTEGER,
    result TEXT,
    evidence TEXT
  ) STRICT;
`;

export function controller(path) {
  return openStore(path, 375, schema);
}

export function readControl(db) {
  const row = db.prepare('SELECT * FROM control WHERE singleton=1').get();
  insist(row, 'not_ready', '控制端尚未初始化');
  return {
    ...row, topology: JSON.parse(row.topology), accepted_policy: JSON.parse(row.accepted_policy),
    original_policy: JSON.parse(row.original_policy)
  };
}

export function writeAt(db, at) {
  timestamp(at);
  const state = readControl(db);
  insist(at >= state.last_time, 'clock_backwards', '业务时钟早于控制端最后记录');
  db.prepare('UPDATE control SET last_time=? WHERE singleton=1').run(at);
  return state;
}

export function findPlan(db, id) {
  const row = db.prepare('SELECT * FROM plans WHERE id=?').get(id);
  insist(row, 'unknown_plan', '没有该变更计划');
  return { ...row, review: JSON.parse(row.review) };
}

export function event(db, at, type, data, id = null) {
  db.prepare('INSERT INTO events(at,plan,kind,detail) VALUES(?,?,?,?)').run(at, id, type, stable(data));
}

export function changeState(db, plan, phase, when) {
  db.prepare('UPDATE plans SET state=?,updated=? WHERE id=?').run(phase, when, plan);
}

export function edgeState(db, id) {
  const edge = db.prepare('SELECT * FROM edges WHERE id=?').get(id);
  insist(edge, 'unknown_gateway', '没有登记此网关');
  return edge;
}
