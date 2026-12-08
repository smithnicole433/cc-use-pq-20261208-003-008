import { digest, DeskError } from '../contract.js';
import { transaction } from '../db.js';
import { readChange, readReceipt } from '../handoff.js';
import { buildMatrix, compileChange } from '../topology/compile.js';
import { inventory, locateGateway } from '../topology/inventory.js';
import { openSeal } from '../trust.js';
import { readControl } from './store.js';

function chainDocs(row, control) {
  const original = JSON.parse(row.body);
  const body = openSeal('change', original, control.authority, readChange);
  if (body.gateway !== row.gateway || body.plan !== row.plan || body.phase !== row.phase
    || body.inventory !== control.topology_hash || body.sequence !== row.sequence
    || body.hash !== row.hash || body.prior !== row.prior || body.issuedAt !== row.sent) {
    throw new DeskError('command_index', '指令和索引不一致');
  }
  if (row.receipt === null) return;
  const received = openSeal('receipt', JSON.parse(row.receipt),
    locateGateway(control.topology, row.gateway).key, readReceipt);
  if (received.gateway !== body.gateway || received.plan !== body.plan || received.phase !== body.phase
    || received.inventory !== body.inventory || received.sequence !== body.sequence || received.hash !== body.hash
    || received.changeHash !== digest(original) || received.appliedAt < row.sent || received.appliedAt > row.received) {
    throw new DeskError('receipt_index', '回执和原指令或归账时间不一致');
  }
}

function checkChain(db, control, issues) {
  const base = buildMatrix(control.topology, control.original_policy);
  const reconstructed = new Map(base.gateways.map(row => [row.id, { sequence: 0, hash: row.hash, pending: false }]));
  let count = 0;
  for (const row of db.prepare('SELECT * FROM commands ORDER BY gateway,sequence').iterate()) {
    const previous = reconstructed.get(row.gateway);
    if (!previous || previous.pending || row.sequence !== previous.sequence + 1 || row.prior !== previous.hash) {
      issues.push({ code: 'sequence_chain', gateway: row.gateway, sequence: row.sequence });
    }
    try {
      chainDocs(row, control);
    } catch (error) {
      if (!(error instanceof DeskError || error instanceof SyntaxError)) throw error;
      issues.push({ code: error.code ?? 'unreadable', gateway: row.gateway, sequence: row.sequence });
    }
    if (row.receipt) reconstructed.set(row.gateway, { sequence: row.sequence, hash: row.hash, pending: false });
    else if (previous) previous.pending = true;
    count += 1;
  }
  for (const row of db.prepare('SELECT * FROM edges').iterate()) {
    const known = reconstructed.get(row.id);
    if (row.sequence !== known?.sequence || row.hash !== known?.hash) issues.push({ code: 'edge_head', gateway: row.id });
    reconstructed.delete(row.id);
  }
  for (const id of reconstructed.keys()) issues.push({ code: 'edge_missing', gateway: id });
  return count;
}

function checkPlans(db, control, issues) {
  const jobs = db.prepare('SELECT * FROM plans ORDER BY created,id').all();
  const grouped = db.prepare(`
    SELECT phase,count(*) AS total,SUM(receipt IS NOT NULL) AS acknowledged
    FROM commands WHERE plan=? GROUP BY phase
  `);
  const auditCommands = db.prepare('SELECT phase,gateway,hash,prior FROM commands WHERE plan=?');
  let active = null;
  for (const job of jobs) {
    try {
      const review = JSON.parse(job.review);
      const { reviewHash, ...document } = review;
      const compiled = compileChange(control.topology, review.base, review.target);
      if (digest(document) !== job.fingerprint || reviewHash !== job.fingerprint
        || job.base_hash !== digest(compiled.base.policy) || digest(compiled.target.policy) !== review.targetHash) {
        issues.push({ code: 'review_hash', plan: job.id });
      }
      for (const row of auditCommands.iterate(job.id)) {
        const next = row.phase === 'restrict' ? compiled.restrictive
          : row.phase === 'restore' ? compiled.base : compiled.target;
        const old = row.phase === 'restrict' ? compiled.base : compiled.restrictive;
        if (next.gateways.find(g => g.id === row.gateway)?.hash !== row.hash
          || old.gateways.find(g => g.id === row.gateway)?.hash !== row.prior) {
          issues.push({ code: 'wrong_wave', plan: job.id, gateway: row.gateway });
        }
      }
    } catch (error) {
      if (!(error instanceof DeskError || error instanceof SyntaxError || error instanceof TypeError)) throw error;
      issues.push({ code: 'unreadable_review', plan: job.id });
    }
    const waves = new Map(grouped.all(job.id).map(row => [row.phase, row]));
    const restriction = waves.get('restrict');
    const final = job.state === 'grant' || job.state === 'complete' ? 'grant'
      : job.state === 'restore' || job.state === 'restored' ? 'restore' : null;
    const edges = control.topology.gateways.length;
    const terminal = final && waves.get(final);
    const activeJob = ['restrict','grant','restore'].includes(job.state);
    const invalid = ['draft','withdrawn'].includes(job.state) ? waves.size !== 0
      : restriction?.total !== edges || waves.size !== (final ? 2 : 1)
        || (final && (restriction?.acknowledged !== edges || terminal?.total !== edges
          || (!activeJob && terminal?.acknowledged !== edges)));
    if (invalid) issues.push({ code: 'phase_state', plan: job.id });
    if (activeJob) {
      if (active !== null) issues.push({ code: 'multiple_active', plan: job.id });
      active = job.id;
    }
  }
  if (active !== control.active) issues.push({ code: 'active_pointer' });
  const last = db.prepare("SELECT plan FROM events WHERE kind IN ('complete','restored') ORDER BY ordinal DESC LIMIT 1").get();
  const row = last && db.prepare('SELECT review,state FROM plans WHERE id=?').get(last.plan);
  const desired = row ? JSON.parse(row.review)[row.state === 'complete' ? 'target' : 'base'] : control.original_policy;
  if (digest(control.accepted_policy) !== digest(desired)) issues.push({ code: 'accepted_policy' });
  return jobs.length;
}

export function audit(db) {
  return transaction(db, () => {
    const control = readControl(db);
    const issues = [];
    if (digest(inventory(control.topology)) !== control.topology_hash) issues.push({ code: 'inventory' });
    const commands = checkChain(db, control, issues);
    const plans = checkPlans(db, control, issues);
    return { ok: issues.length === 0, issues, commands, plans };
  }, true);
}
