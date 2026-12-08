import { digest, exact, insist, name, pick, sortedBy, unique, whole } from '../contract.js';
import { block, contains, ipv4 } from './address.js';
import { pair, parseFlow, tuple } from './inventory.js';

export function readPermission(input) {
  exact(input, ['allow'], '策略');
  unique(input.allow, 800, parseFlow, '允许项');
  return { allow: sortedBy(input.allow, tuple) };
}

export function buildMatrix(topology, input) {
  const policy = readPermission(input);
  const paths = new Map(topology.paths.map(path => [pair(path), path.via]));
  const zones = new Map(topology.zones.map(zone => [zone.id, zone.cidr]));
  const services = new Map(topology.services.map(service => [service.id, service]));
  const byGateway = new Map(topology.gateways.map(site => [site.id, []]));
  const allowed = new Set(policy.allow.map(tuple));
  for (const flow of topology.essential) {
    insist(allowed.has(tuple(flow)), 'essential_unavailable', `必需连通未获保留 ${tuple(flow)}`);
  }
  for (const flow of policy.allow) {
    const via = paths.get(pair(flow));
    const service = services.get(flow.service);
    insist(via && service, 'unknown_flow', `权限引用未登记路径或服务 ${tuple(flow)}`);
    const rule = {
      id: tuple(flow), source: zones.get(flow.from), destination: zones.get(flow.to),
      protocol: service.protocol, port: service.port
    };
    for (const id of via) byGateway.get(id).push(rule);
  }
  return {
    policy,
    gateways: topology.gateways.map(gateway => {
      const rules = byGateway.get(gateway.id);
      return { id: gateway.id, rules, hash: digest(rules) };
    })
  };
}

export function restrictBetween(topology, before, after) {
  const permitted = new Set(after.allow.map(tuple));
  return buildMatrix(topology, { allow: before.allow.filter(flow => permitted.has(tuple(flow))) });
}

export function compileChange(topology, before, after) {
  const base = buildMatrix(topology, before);
  const target = buildMatrix(topology, after);
  insist(digest(base.policy) !== digest(target.policy), 'unchanged', '目标策略与已批准策略相同');
  const restrictive = restrictBetween(topology, base.policy, target.policy);
  const previous = new Set(base.policy.allow.map(tuple));
  const future = new Set(target.policy.allow.map(tuple));
  return {
    base, restrictive, target,
    added: target.policy.allow.filter(flow => !previous.has(tuple(flow))),
    removed: base.policy.allow.filter(flow => !future.has(tuple(flow)))
  };
}

export function readRules(rules) {
  let last = '';
  unique(rules, 800, item => {
    exact(item, ['id','source','destination','protocol','port'], '网关规则');
    insist(typeof item.id === 'string', 'input', '规则编号不符合协议');
    const parts = item.id.split('/');
    insist(parts.length === 3 && parts.every(part => name(part, '规则编号')), 'input', '规则编号不符合协议');
    insist(item.id > last, 'rule_order', '网关规则须按编号严格排序');
    last = item.id;
    block(item.source);
    block(item.destination);
    pick(item.protocol, ['tcp','udp'], '传输协议');
    whole(item.port, '端口', 1, 65535);
    return item.id;
  }, '规则');
  return rules;
}

export function readPacket(value) {
  exact(value, ['source','destination','protocol','port'], '合成流量');
  ipv4(value.source);
  ipv4(value.destination);
  pick(value.protocol, ['tcp','udp'], '传输协议');
  whole(value.port, '端口', 1, 65535);
  return value;
}

export function roomFor(rules, packet) {
  const from = ipv4(packet.source);
  const to = ipv4(packet.destination);
  return rules.find(rule => rule.protocol === packet.protocol && rule.port === packet.port
    && contains(block(rule.source), from) && contains(block(rule.destination), to));
}
