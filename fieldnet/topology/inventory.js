import { exact, insist, name, pick, sortedBy, unique, whole } from '../contract.js';
import { publicIdentity } from '../trust.js';
import { disjoint } from './address.js';

export const tuple = entry => entry.from + '/' + entry.to + '/' + entry.service;
export const pair = entry => entry.from + '/' + entry.to;

function zone(value) {
  exact(value, ['id','cidr'], '区段');
  return name(value.id, '区段');
}

function service(value) {
  exact(value, ['id','protocol','port'], '服务');
  name(value.id, '服务');
  pick(value.protocol, ['tcp','udp'], '传输协议');
  whole(value.port, '端口', 1, 65535);
  return value.id;
}

function gateway(value) {
  exact(value, ['id','key'], '网关');
  name(value.id, '网关');
  publicIdentity(value.key);
  return value.id;
}

export function parseFlow(value) {
  exact(value, ['from','to','service'], '权限项');
  name(value.from, '源区段');
  name(value.to, '目的区段');
  name(value.service, '服务');
  insist(value.from !== value.to, 'same_zone', '区段内访问由本地维护，不属于跨区策略');
  return tuple(value);
}

function pathCheck(path, zones, gateways) {
  exact(path, ['from','to','via'], '已知路径');
  insist(zones.has(path.from) && zones.has(path.to) && path.from !== path.to,
    'path', '路径需关联两个不同的已登记区段');
  unique(path.via, 16, id => {
    insist(gateways.has(id), 'path', '路径使用未登记网关');
    return id;
  }, '路径跳点', 1);
  return pair(path);
}

export function inventory(input) {
  exact(input, ['zones','services','gateways','paths','essential'], '演练网清单');
  unique(input.zones, 40, zone, '区段', 2);
  disjoint(input.zones);
  unique(input.services, 40, service, '服务', 1);
  unique(input.services, 40, item => item.protocol + '/' + item.port, '协议端口', 1);
  unique(input.gateways, 32, gateway, '网关', 1);
  unique(input.gateways, 32, item => item.key, '网关公钥', 1);
  const zones = new Set(input.zones.map(x => x.id));
  const gateways = new Set(input.gateways.map(x => x.id));
  const paths = new Set(unique(input.paths, 100, p => pathCheck(p, zones, gateways), '路径', 1).map(pair));
  const services = new Set(input.services.map(x => x.id));
  unique(input.essential, 400, flow => {
    const id = parseFlow(flow);
    insist(paths.has(pair(flow)) && services.has(flow.service), 'essential', '必需流需关联现有路径和服务');
    return id;
  }, '必需流');
  return {
    zones: sortedBy(input.zones, x => x.id),
    services: sortedBy(input.services, x => x.id),
    gateways: sortedBy(input.gateways, x => x.id),
    paths: sortedBy(input.paths, pair),
    essential: sortedBy(input.essential, tuple)
  };
}

export function locateGateway(document, id) {
  const gateway = document.gateways.find(item => item.id === id);
  insist(gateway, 'unknown_gateway', '没有此演练网关');
  return gateway;
}
