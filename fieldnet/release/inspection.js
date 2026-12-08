import { randomBytes } from 'node:crypto';
import { digest, hashText, insist, name, stable, timestamp, whole } from '../contract.js';
import { transaction } from '../db.js';
import { readProof } from '../handoff.js';
import { locateGateway } from '../topology/inventory.js';
import { openSeal } from '../trust.js';
import { edgeState, event, readControl, writeAt } from './store.js';

export function requestInspection(db, id, now, ttl = 60000) {
  name(id, '网关');
  whole(ttl, '挑战有效毫秒', 1000, 300000);
  return transaction(db, () => {
    writeAt(db, now);
    const edge = edgeState(db, id);
    const challenge = randomBytes(32).toString('hex');
    const expires = now + ttl;
    timestamp(expires);
    db.prepare('INSERT INTO inspections VALUES(?,?,?,?,?,?,NULL,NULL,NULL)')
      .run(challenge, id, edge.sequence, edge.hash, now, expires);
    event(db, now, 'inspection_requested', { id, challenge, expires });
    return { gateway: id, challenge, expiresAt: expires, sequence: edge.sequence, hash: edge.hash };
  });
}

function classify(db, requested, proof) {
  const head = edgeState(db, proof.gateway);
  if (head.sequence !== requested.sequence || head.hash !== requested.hash) return 'changed_since_request';
  if (proof.sequence === head.sequence && proof.hash === head.hash) return 'confirmed';
  const pending = db.prepare('SELECT hash,sent FROM commands WHERE gateway=? AND sequence=? AND receipt IS NULL')
    .get(proof.gateway, proof.sequence);
  if (pending && pending.hash === proof.hash && pending.sent <= proof.observedAt
    && proof.sequence === head.sequence + 1) return 'waiting_receipt';
  return 'mismatch';
}

export function importInspection(db, signed, now) {
  timestamp(now);
  readProof(signed?.body);
  return transaction(db, () => {
    const control = readControl(db);
    const device = locateGateway(control.topology, signed.body.gateway);
    const proof = openSeal('proof', signed, device.key, readProof);
    const asked = db.prepare('SELECT * FROM inspections WHERE challenge=?').get(proof.challenge);
    insist(asked && asked.gateway === proof.gateway && proof.inventory === control.topology_hash,
      'binding', '观察材料不属于该部署挑战');
    if (asked.evidence) {
      insist(digest(JSON.parse(asked.evidence)) === digest(signed), 'inspection_conflict', '该挑战已有不同观察');
      return { gateway: proof.gateway, result: asked.result, replayed: true };
    }
    insist(proof.observedAt >= asked.opened && proof.observedAt <= now && now < asked.expires,
      'inspection_time', '观察未在该挑战的处理窗口内');
    writeAt(db, now);
    const result = classify(db, asked, proof);
    db.prepare('UPDATE inspections SET observed=?,result=?,evidence=? WHERE challenge=?')
      .run(now, result, stable(signed), proof.challenge);
    event(db, now, 'inspection_closed', { gateway: proof.gateway, challenge: proof.challenge, result });
    return { gateway: proof.gateway, result, replayed: false };
  });
}

export function inspectionStatus(db, challenge, now) {
  hashText(challenge, '核对挑战');
  timestamp(now);
  const row = db.prepare('SELECT * FROM inspections WHERE challenge=?').get(challenge);
  insist(row, 'unknown_inspection', '没有此核对挑战');
  return {
    gateway: row.gateway, sequence: row.sequence, expected: row.hash,
    openedAt: row.opened, expiresAt: row.expires, receivedAt: row.observed,
    status: row.result ?? (now >= row.expires ? 'expired' : 'waiting'),
    proof: row.evidence === null ? null : JSON.parse(row.evidence)
  };
}
