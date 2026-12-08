import { digest, exact, hashText, insist, name, stable, timestamp } from '../contract.js';
import { openStore, transaction } from '../db.js';
import { readChange, readProfile } from '../handoff.js';
import { roomFor, readPacket } from '../topology/compile.js';
import { openSeal, publicIdentity, seal } from '../trust.js';

const schema = `
  CREATE TABLE local (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    gateway TEXT NOT NULL,
    authority TEXT NOT NULL,
    device TEXT NOT NULL,
    inventory TEXT NOT NULL,
    boot_hash TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    hash TEXT NOT NULL,
    rules TEXT NOT NULL,
    applied INTEGER NOT NULL,
    plan TEXT,
    phase TEXT
  ) STRICT;
  CREATE TABLE applied (
    sequence INTEGER PRIMARY KEY,
    change_hash TEXT NOT NULL,
    signed_receipt TEXT NOT NULL
  ) STRICT;
`;

export function device(path) {
  return openStore(path, 376, schema);
}

export function localState(db) {
  const row = db.prepare('SELECT * FROM local WHERE singleton=1').get();
  insist(row, 'not_ready', '网关未安装初始规则');
  return row;
}

export function configure(db, profile, trust, when) {
  timestamp(when);
  exact(trust, ['gateway','authority','device'], '本地配置信任');
  name(trust.gateway, '网关');
  publicIdentity(trust.authority);
  publicIdentity(trust.device);
  const body = openSeal('profile', profile, trust.authority, readProfile);
  insist(body.gateway === trust.gateway && body.authority === trust.authority && body.device === trust.device,
    'binding', '装机材料不属于已登记的本地网关');
  return transaction(db, () => {
    const old = db.prepare('SELECT * FROM local').get();
    if (old) {
      insist(old.authority === body.authority && old.gateway === body.gateway && old.device === body.device
        && old.inventory === body.inventory && old.boot_hash === digest(profile),
      'existing_config', '已安装网关不能覆盖原信任或重置前沿');
      return { sequence: old.sequence, hash: old.hash, replayed: true };
    }
    db.prepare('INSERT INTO local VALUES(1,?,?,?,?,?,0,?,?,?,NULL,NULL)').run(
      body.gateway, body.authority, body.device, body.inventory, digest(profile), body.hash, stable(body.rules), when);
    return { sequence: 0, hash: body.hash, replayed: false };
  });
}

function validateTransition(current, change) {
  insist(change.sequence === current.sequence + 1 && change.prior === current.hash,
    'head_conflict', '指令不衔接网关已应用的前沿');
  if (change.phase === 'restrict') {
    insist(current.phase !== 'restrict', 'phase', '上一次收紧尚无终局动作');
    const before = new Set(JSON.parse(current.rules).map(digest));
    insist(change.rules.every(rule => before.has(digest(rule))), 'restriction_expands', '收紧不得添加新规则');
  } else {
    insist(current.phase === 'restrict' && change.plan === current.plan, 'phase', '终局指令未衔接同一计划的收紧');
  }
}

export function apply(db, input, privateKey, when) {
  timestamp(when);
  return transaction(db, () => {
    const local = localState(db);
    const change = openSeal('change', input, local.authority, readChange);
    insist(change.gateway === local.gateway && change.inventory === local.inventory,
      'binding', '指令不属于本网关或部署拓扑');
    const changeHash = digest(input);
    const old = db.prepare('SELECT * FROM applied WHERE sequence=?').get(change.sequence);
    if (old) {
      insist(old.change_hash === changeHash, 'sequence_conflict', '此序号已用于另一指令');
      return { receipt: JSON.parse(old.signed_receipt), replayed: true };
    }
    validateTransition(local, change);
    insist(when >= local.applied && when >= change.issuedAt, 'clock_backwards', '加载时间早于网关前沿或签发时间');
    const receipt = seal('receipt', {
      gateway: local.gateway, inventory: local.inventory, plan: change.plan, phase: change.phase,
      sequence: change.sequence, changeHash, hash: change.hash, appliedAt: when
    }, privateKey, local.device);
    db.prepare('UPDATE local SET sequence=?,hash=?,rules=?,applied=?,plan=?,phase=? WHERE singleton=1')
      .run(change.sequence, change.hash, stable(change.rules), when, change.plan, change.phase);
    db.prepare('INSERT INTO applied VALUES(?,?,?)').run(change.sequence, changeHash, stable(receipt));
    return { receipt, replayed: false };
  });
}

export function testLocal(db, input) {
  const packet = readPacket(input);
  const head = localState(db);
  const rules = JSON.parse(head.rules);
  insist(digest(rules) === head.hash, 'local_integrity', '本地规则与控制摘要不一致');
  const selected = roomFor(rules, packet);
  return { gateway: head.gateway, sequence: head.sequence, hash: head.hash,
    verdict: selected ? 'allow' : 'deny', rule: selected?.id ?? null };
}

export function localProof(db, challenge, key, now) {
  timestamp(now);
  hashText(challenge, '核对挑战');
  const head = localState(db);
  insist(now >= head.applied, 'clock_backwards', '观察时刻早于最近一次加载');
  return seal('proof', {
    gateway: head.gateway, inventory: head.inventory, sequence: head.sequence,
    hash: digest(JSON.parse(head.rules)), observedAt: now, challenge
  }, key, head.device);
}
