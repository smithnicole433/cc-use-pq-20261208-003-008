import { digest, exact, hashText, insist, name, stable, timestamp, whole } from '../contract.js';
import { transaction } from '../db.js';
import { compileChange, readPermission } from '../topology/compile.js';
import { changeState, event, findPlan, readControl, writeAt } from './store.js';

function gatewayImpact(compiled) {
  return compiled.base.gateways.map((item, index) => {
    const protective = compiled.restrictive.gateways[index];
    const final = compiled.target.gateways[index];
    return {
      gateway: item.id,
      base: item.hash,
      restrictive: protective.hash,
      target: final.hash,
      removed: item.rules.length - protective.rules.length,
      added: final.rules.length - protective.rules.length
    };
  });
}

export function preview(db, policyInput) {
  const control = readControl(db);
  const compiled = compileChange(control.topology, control.accepted_policy, policyInput);
  const verdict = {
    topologyHash: control.topology_hash,
    baseHash: digest(compiled.base.policy),
    targetHash: digest(compiled.target.policy),
    base: compiled.base.policy,
    target: compiled.target.policy,
    additional: compiled.added,
    retired: compiled.removed,
    gateways: gatewayImpact(compiled)
  };
  return { ...verdict, reviewHash: digest(verdict) };
}

export function draft(db, input, when) {
  exact(input, ['id','target'], '变更申请');
  name(input.id, '变更计划');
  timestamp(when);
  const target = readPermission(input.target);
  return transaction(db, () => {
    const old = db.prepare('SELECT * FROM plans WHERE id=?').get(input.id);
    if (old) {
      const review = JSON.parse(old.review);
      insist(review.targetHash === digest(target), 'plan_conflict', '计划编号已绑定其他目标');
      return { id: input.id, state: old.state, review, replayed: true };
    }
    writeAt(db, when);
    const review = preview(db, target);
    db.prepare("INSERT INTO plans VALUES(?,?,?,?,'draft',?,?)")
      .run(input.id, stable(review), review.reviewHash, review.baseHash, when, when);
    event(db, when, 'draft', { reviewHash: review.reviewHash, baseHash: review.baseHash }, input.id);
    return { id: input.id, state: 'draft', review, replayed: false };
  });
}

export function readReview(db, id) {
  name(id, '变更计划');
  const plan = findPlan(db, id);
  return { id, state: plan.state, createdAt: plan.created, lastAt: plan.updated, review: plan.review };
}

export function withdrawDraft(db, id, hash, when) {
  name(id, '变更计划');
  hashText(hash, '审核摘要');
  timestamp(when);
  return transaction(db, () => {
    const plan = findPlan(db,id);
    insist(plan.fingerprint === hash, 'review_conflict', '撤回必须指向指定审核材料');
    if (plan.state === 'withdrawn') return { id, state:plan.state, replayed:true };
    insist(plan.state === 'draft', 'phase_conflict', '已下发计划须按收紧和恢复流程处理');
    writeAt(db,when);
    changeState(db,id,'withdrawn',when);
    event(db,when,'withdrawn',{reviewHash:hash},id);
    return { id,state:'withdrawn',replayed:false };
  });
}

export function reviewQueue(db, { after = '', limit = 50 } = {}) {
  if (after) name(after,'上一计划编号');
  whole(limit,'页长',1,100);
  return transaction(db,() => {
    const control = readControl(db);
    const base = digest(control.accepted_policy);
    const rows = db.prepare(`
      SELECT id,base_hash,fingerprint,created FROM plans
      WHERE state='draft' AND id>? ORDER BY id LIMIT ?
    `).all(after,limit+1);
    const items = rows.slice(0,limit).map(row => ({
      id:row.id, reviewHash:row.fingerprint, basedOn:row.base_hash, createdAt:row.created,
      eligible:row.base_hash === base, canStart:row.base_hash === base && control.active === null
    }));
    return { active:control.active, items, next:rows.length > limit ? items.at(-1).id : null };
  },true);
}
