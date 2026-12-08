import { digest, hashText, insist, name, pick, stable, timestamp, whole } from '../contract.js';
import { transaction } from '../db.js';
import { phases, readReceipt } from '../handoff.js';
import { buildMatrix, compileChange } from '../topology/compile.js';
import { locateGateway } from '../topology/inventory.js';
import { openSeal, seal } from '../trust.js';
import { changeState, edgeState, event, findPlan, readControl, writeAt } from './store.js';

function issueWave(db, plan, control, phase, matrix, prior, key, when) {
  const insert = db.prepare('INSERT INTO commands VALUES(?,?,?,?,?,?,?,?,NULL,NULL)');
  for (const [index, after] of matrix.gateways.entries()) {
    const edge = edgeState(db, after.id);
    insist(edge.hash === prior.gateways[index].hash, 'unexpected_head', `网关 ${edge.id} 归账前沿偏离预期`);
    const sequence = whole(edge.sequence + 1, '更新序号', 1);
    const envelope = seal('change', {
      gateway: edge.id, plan: plan.id, inventory: control.topology_hash, phase,
      sequence, prior: edge.hash, hash: after.hash, rules: after.rules, issuedAt: when
    }, key, control.authority);
    insert.run(plan.id, phase, edge.id, sequence, after.hash, edge.hash, stable(envelope), when);
  }
  changeState(db, plan.id, phase, when);
  event(db, when, 'wave_issued', { phase, gateways: matrix.gateways.length }, plan.id);
}

export function startRelease(db, id, reviewHash, key, when) {
  name(id, '计划');
  hashText(reviewHash, '批准计划摘要');
  return transaction(db, () => {
    const plan = findPlan(db, id);
    insist(plan.fingerprint === reviewHash, 'review_conflict', '批准摘要与计划不一致');
    insist(plan.state !== 'withdrawn', 'phase_conflict', '计划已经撤回');
    if (plan.state !== 'draft') return { state: plan.state, replayed: true };
    const control = writeAt(db, when);
    insist(control.active === null, 'busy_plan', '有未收口的在线变更');
    insist(plan.base_hash === digest(control.accepted_policy), 'stale_plan', '计划审核基线已变化');
    const compiled = compileChange(control.topology, plan.review.base, plan.review.target);
    issueWave(db, plan, control, 'restrict', compiled.restrictive, compiled.base, key, when);
    db.prepare('UPDATE control SET active=? WHERE singleton=1').run(id);
    return { state: 'restrict', replayed: false };
  });
}

export function chooseFinal(db, id, phase, key, when) {
  name(id, '计划');
  pick(phase, ['grant','restore'], '终局动作');
  return transaction(db, () => {
    const plan = findPlan(db, id);
    if (plan.state === phase || plan.state === (phase === 'grant' ? 'complete' : 'restored')) {
      return { state: plan.state, replayed: true };
    }
    insist(plan.state === 'restrict', 'phase_conflict', '计划不能执行此终局动作');
    const control = writeAt(db, when);
    insist(control.active === id, 'phase_conflict', '计划未占有控制端变更槽位');
    const { n } = db.prepare("SELECT count(*) n FROM commands WHERE plan=? AND phase='restrict' AND receipt IS NULL").get(id);
    insist(n === 0, 'awaiting_receipts', '仍有网关没有确认收紧');
    const compiled = compileChange(control.topology, plan.review.base, plan.review.target);
    const goal = phase === 'grant' ? compiled.target : compiled.base;
    issueWave(db, plan, control, phase, goal, compiled.restrictive, key, when);
    return { state: phase, replayed: false };
  });
}

export function issuedCommand(db, id, phase, gateway) {
  name(id, '计划');
  pick(phase, phases, '阶段');
  name(gateway, '网关');
  const row = db.prepare('SELECT body FROM commands WHERE plan=? AND phase=? AND gateway=?').get(id, phase, gateway);
  insist(row, 'not_issued', '未签发此阶段的网关指令');
  return JSON.parse(row.body);
}

function settleIfComplete(db, control, plan, phase, now) {
  if (phase === 'restrict') return phase;
  const { n } = db.prepare('SELECT count(*) n FROM commands WHERE plan=? AND phase=? AND receipt IS NULL').get(plan.id, phase);
  if (n) return phase;
  const finished = phase === 'grant' ? 'complete' : 'restored';
  const policy = phase === 'grant' ? plan.review.target : plan.review.base;
  const installed = buildMatrix(control.topology, policy);
  for (const gateway of installed.gateways) {
    insist(edgeState(db, gateway.id).hash === gateway.hash, 'unexpected_head', '终局回执与目标不一致');
  }
  changeState(db, plan.id, finished, now);
  db.prepare('UPDATE control SET accepted_policy=?,active=NULL WHERE singleton=1').run(stable(policy));
  event(db, now, finished, { policyHash: digest(policy) }, plan.id);
  return finished;
}

export function acceptReceipt(db, signed, now) {
  timestamp(now);
  readReceipt(signed?.body);
  return transaction(db, () => {
    const control = readControl(db);
    const receipt = openSeal('receipt', signed, locateGateway(control.topology, signed.body.gateway).key, readReceipt);
    insist(receipt.inventory === control.topology_hash, 'binding', '回执不属于本部署拓扑');
    const command = db.prepare('SELECT * FROM commands WHERE plan=? AND phase=? AND gateway=?')
      .get(receipt.plan, receipt.phase, receipt.gateway);
    insist(command && receipt.sequence === command.sequence && receipt.hash === command.hash
      && receipt.changeHash === digest(JSON.parse(command.body)),
    'binding', '回执未绑定原指令及目标前沿');
    const plan = findPlan(db, receipt.plan);
    if (command.receipt !== null) {
      insist(digest(JSON.parse(command.receipt)) === digest(signed), 'receipt_conflict', '同一指令已有另一份回执');
      return { state: plan.state, replayed: true };
    }
    insist(control.active === plan.id && plan.state === receipt.phase, 'phase_conflict', '回执不属于当前待完成阶段');
    insist(receipt.appliedAt >= command.sent && receipt.appliedAt <= now,
      'receipt_time', '回执观察时间与指令先后不符');
    writeAt(db, now);
    const old = edgeState(db, receipt.gateway);
    insist(old.hash === command.prior && old.sequence + 1 === receipt.sequence,
      'unexpected_head', '回执无法衔接原有归账前沿');
    db.prepare('UPDATE edges SET sequence=?,hash=? WHERE id=?').run(receipt.sequence, receipt.hash, receipt.gateway);
    db.prepare('UPDATE commands SET receipt=?,received=? WHERE plan=? AND phase=? AND gateway=?')
      .run(stable(signed), now, receipt.plan, receipt.phase, receipt.gateway);
    event(db, now, 'acknowledged', { gateway: receipt.gateway, phase: receipt.phase, sequence: receipt.sequence, hash: receipt.hash }, plan.id);
    return { state: settleIfComplete(db, control, plan, receipt.phase, now), replayed: false };
  });
}
