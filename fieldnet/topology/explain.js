import { insist, name } from '../contract.js';
import { transaction } from '../db.js';
import { edgeState, findPlan, readControl } from '../release/store.js';
import { ipv4, block, contains } from './address.js';
import { buildMatrix, compileChange, readPacket, roomFor } from './compile.js';

function describeRoute(topology, packet) {
  const from = topology.zones.find(zone => contains(block(zone.cidr), ipv4(packet.source)));
  const to = topology.zones.find(zone => contains(block(zone.cidr), ipv4(packet.destination)));
  if (!from || !to) return { from: from?.id ?? null, to: to?.id ?? null, reason: 'unregistered_address' };
  if (from.id === to.id) return { from: from.id, to: to.id, reason: 'same_zone' };
  const route = topology.paths.find(path => path.from === from.id && path.to === to.id);
  if (!route) return { from: from.id, to: to.id, reason: 'no_declared_path' };
  const service = topology.services.find(x => x.protocol === packet.protocol && x.port === packet.port);
  return { from: from.id, to: to.id, via: route.via, service: service?.id ?? null,
    reason: service ? null : 'unknown_service' };
}

function verdict(packet, route, matrix) {
  if (route.reason) return { verdict: 'deny', reason: route.reason, hops: [] };
  const hops = route.via.map(id => {
    const entry = matrix.find(row => row.id === id);
    const match = roomFor(entry.rules, packet);
    return { id, rule: match?.id ?? null, sequence: entry.sequence ?? null,
      verdict: match ? 'allow' : 'deny' };
  });
  const blocked = hops.find(hop => hop.verdict === 'deny');
  return { verdict: blocked ? 'deny' : 'allow', reason: blocked ? 'blocked_on_path' : null,
    firstDeny: blocked?.id ?? null, hops };
}

function confirmedMatrix(db, control) {
  const initial = buildMatrix(control.topology, control.original_policy);
  const get = db.prepare('SELECT body FROM commands WHERE receipt IS NOT NULL AND gateway=? AND sequence=?');
  return initial.gateways.map(row => {
    const edge = edgeState(db, row.id);
    const last = get.get(row.id, edge.sequence);
    insist(edge.sequence === 0 || last, 'head_conflict', '归账前沿找不到凭证');
    return { id: row.id, sequence: edge.sequence, rules: last ? JSON.parse(last.body).body.rules : row.rules };
  });
}

export function explainAt(db, input, id = null) {
  const packet = readPacket(input);
  if (id !== null) name(id, '变更计划');
  return transaction(db, () => {
    const control = readControl(db);
    const route = describeRoute(control.topology, packet);
    const commissioned = buildMatrix(control.topology, control.accepted_policy);
    const output = {
      route,
      approved: verdict(packet, route, commissioned.gateways),
      reported: verdict(packet, route, confirmedMatrix(db, control)),
      active: control.active
    };
    if (id !== null) {
      const plan = findPlan(db, id);
      const compiled = compileChange(control.topology, plan.review.base, plan.review.target);
      output.preview = {
        plan: id, base: verdict(packet, route, compiled.base.gateways),
        restrict: verdict(packet, route, compiled.restrictive.gateways),
        final: verdict(packet, route, compiled.target.gateways)
      };
    }
    return output;
  }, true);
}
