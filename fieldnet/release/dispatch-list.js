import { name, pick, whole } from '../contract.js';
import { transaction } from '../db.js';
import { phases } from '../handoff.js';
import { edgeState, findPlan, readControl } from './store.js';

export function pendingCommands(db, { gateway = null, after = 0, limit = 50 } = {}) {
  whole(limit, '页长', 1, 100);
  whole(after, '上一页位置');
  if (gateway !== null) name(gateway, '网关');
  return transaction(db, () => {
    const control = readControl(db);
    if (gateway !== null) edgeState(db, gateway);
    const rows = db.prepare(`
      SELECT rowid AS cursor,plan,phase,gateway,sequence,hash,body FROM commands
      WHERE receipt IS NULL AND plan=? AND (? IS NULL OR gateway=?) AND rowid>?
      ORDER BY rowid LIMIT ?
    `).all(control.active, gateway, gateway, after, limit + 1);
    const items = rows.slice(0, limit).map(row => ({
      cursor: row.cursor, plan: row.plan, phase: row.phase, gateway: row.gateway,
      sequence: row.sequence, hash: row.hash, signedChange: JSON.parse(row.body)
    }));
    return { active: control.active, items, next: rows.length > limit ? items.at(-1).cursor : null };
  }, true);
}

export function commandEvidence(db, id, gateway, phase) {
  name(id, '计划');
  name(gateway, '网关');
  pick(phase, phases, '阶段');
  return transaction(db, () => {
    const control = readControl(db);
    const plan = findPlan(db, id);
    const record = db.prepare('SELECT * FROM commands WHERE plan=? AND gateway=? AND phase=?').get(id,gateway,phase);
    const edge = edgeState(db, gateway);
    return {
      plan: id, reviewHash: plan.fingerprint, inventoryHash: control.topology_hash,
      phase, gateway, sequence: record?.sequence ?? null, expectedHead: edge.sequence,
      command: record ? JSON.parse(record.body) : null,
      receipt: record?.receipt ? JSON.parse(record.receipt) : null,
      receivedAt: record?.received ?? null
    };
  }, true);
}
