import { digest, insist, name, whole } from '../contract.js';
import { transaction } from '../db.js';
import { buildMatrix, compileChange } from '../topology/compile.js';
import { parseFlow, pair, tuple } from '../topology/inventory.js';
import { edgeState, findPlan, readControl } from './store.js';

export function releaseStatus(db, id) {
  name(id, '变更计划');
  return transaction(db, () => {
    const plan = findPlan(db, id);
    const rows = db.prepare(`
      SELECT phase,gateway,sequence,hash,receipt,sent,received
      FROM commands WHERE plan=? ORDER BY sequence,gateway
    `).all(plan.id);
    return {
      id, state: plan.state, reviewHash: plan.fingerprint, baseHash: plan.base_hash,
      targetHash: plan.review.targetHash, approvedPolicy: digest(readControl(db).accepted_policy),
      edges: rows.map(row => ({
        phase: row.phase, gateway: row.gateway, sequence: row.sequence, hash: row.hash,
        issuedAt: row.sent, receivedAt: row.received ?? null, acknowledged: Boolean(row.receipt)
      }))
    };
  }, true);
}

function rulesByState(db, id, current) {
  const expected = edgeState(db, id);
  const candidate = db.prepare(`
    SELECT body FROM commands WHERE gateway=? AND sequence=? AND receipt IS NOT NULL
  `).get(id, expected.sequence);
  const rules = candidate ? JSON.parse(candidate.body).body.rules : current.rules;
  insist(digest(rules) === expected.hash, 'head_conflict', '当前网关归账前沿无法验证');
  return { rules, sequence: expected.sequence };
}

export function flowStatus(db, input) {
  const id = parseFlow(input);
  return transaction(db, () => {
    const control = readControl(db);
    const path = control.topology.paths.find(entry => pair(entry) === pair(input));
    insist(path && control.topology.services.some(item => item.id === input.service),
      'unknown_flow', '该路径或服务未登记');
    const initial = buildMatrix(control.topology, control.original_policy);
    const edges = path.via.map(gateway => {
      const { rules, sequence } = rulesByState(db, gateway, initial.gateways.find(item => item.id === gateway));
      return { gateway, sequence, acknowledged: rules.some(rule => rule.id === id) };
    });
    const inFlight = control.active !== null;
    return {
      flow: id, edges, active: control.active,
      approved: control.accepted_policy.allow.some(flow => tuple(flow) === id),
      lastConfirmedPath: edges.every(edge => edge.acknowledged) ? 'allow' : 'deny',
      mayHaveUnreportedChanges: inFlight && edges.some(edge => db.prepare(
        'SELECT 1 FROM commands WHERE plan=? AND gateway=? AND receipt IS NULL'
      ).get(control.active, edge.gateway))
    };
  }, true);
}

export function planContinuity(db, id) {
  name(id, '计划');
  return transaction(db, () => {
    const control = readControl(db);
    const plan = findPlan(db, id);
    const compiled = compileChange(control.topology, plan.review.base, plan.review.target);
    const { base, restrictive, target } = compiled;
    const pathFor = flow => control.topology.paths.find(item => pair(item) === pair(flow));
    const covers = (matrix, flow) => pathFor(flow).via.every(hop => matrix.gateways
      .find(row => row.id === hop).rules.some(rule => rule.id === tuple(flow)));
    return {
      id, reviewHash: plan.fingerprint,
      essential: control.topology.essential.map(flow => ({
        id: tuple(flow), base: covers(base, flow), restricted: covers(restrictive, flow), target: covers(target, flow)
      })),
      pathsAdded: compiled.added.map(flow => ({ id: tuple(flow), via: pathFor(flow).via })),
      pathsRemoved: compiled.removed.map(flow => ({ id: tuple(flow), via: pathFor(flow).via }))
    };
  }, true);
}

export function readEvents(db, { id = null, after = 0, limit = 100 } = {}) {
  readControl(db);
  if (id !== null) findPlan(db, name(id, '计划'));
  whole(after, '上一页编号', 0);
  whole(limit, '页长', 1, 250);
  const rows = db.prepare(`
    SELECT * FROM events WHERE ordinal>? AND (? IS NULL OR plan=?) ORDER BY ordinal LIMIT ?
  `).all(after, id, id, limit + 1);
  const page = rows.slice(0, limit).map(row => ({ ...row, detail: JSON.parse(row.detail) }));
  return { rows: page, next: rows.length > limit ? page.at(-1).ordinal : null };
}
