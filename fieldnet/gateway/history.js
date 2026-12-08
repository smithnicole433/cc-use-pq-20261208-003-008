import { exact, hashText, insist, whole } from '../contract.js';
import { transaction } from '../db.js';
import { localState } from './local.js';

export function storedReceipt(db, input) {
  exact(input, ['sequence','changeHash'], '回执补取请求');
  whole(input.sequence, '更新序号', 1);
  hashText(input.changeHash, '指令摘要');
  localState(db);
  const row = db.prepare('SELECT * FROM applied WHERE sequence=?').get(input.sequence);
  insist(row && row.change_hash === input.changeHash, 'unknown_receipt', '无此指令的已签回执');
  return JSON.parse(row.signed_receipt);
}

export function localActivity(db, { after = 0, limit = 50 } = {}) {
  whole(after, '上一序号', 0);
  whole(limit, '页长', 1, 100);
  return transaction(db, () => {
    const head = localState(db);
    const rows = db.prepare(`
      SELECT sequence,change_hash,signed_receipt FROM applied WHERE sequence>? ORDER BY sequence LIMIT ?
    `).all(after, limit + 1);
    const items = rows.slice(0,limit).map(row => {
      const { body } = JSON.parse(row.signed_receipt);
      return { sequence: row.sequence, plan: body.plan, phase: body.phase,
        rules: body.hash, changeHash: row.change_hash, appliedAt: body.appliedAt };
    });
    return { gateway: head.gateway, headSequence: head.sequence, headHash: head.hash,
      items, next: rows.length > limit ? items.at(-1).sequence : null };
  }, true);
}
