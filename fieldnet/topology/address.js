import { insist, whole } from '../contract.js';

export function ipv4(text) {
  insist(typeof text === 'string' && /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/u.test(text),
    'address', '需要标准 IPv4 十进制地址');
  const octets = text.split('.').map(value => whole(Number(value), '地址节', 0, 255));
  return octets.reduce((encoded, n) => encoded * 256 + n, 0);
}

const documentationBlocks = ['192.0.2.0', '198.51.100.0', '203.0.113.0'].map(ipv4);

export function block(text) {
  insist(typeof text === 'string' && /^[^/]+\/(?:2[4-9]|3[0-2])$/u.test(text),
    'address', '演练网段需要文档地址及 /24 至 /32 前缀');
  const [raw, bits] = text.split('/');
  const start = ipv4(raw);
  const size = 2 ** (32 - Number(bits));
  insist(start % size === 0, 'address', '网段须使用对齐的网络地址');
  const end = start + size - 1;
  insist(documentationBlocks.some(base => start >= base && end < base + 256),
    'address', '演练仅使用三个文档 IPv4 网段');
  return { start, end };
}

export function contains(range, address) {
  return range.start <= address && address <= range.end;
}

export function disjoint(zones) {
  const ranges = zones.map(zone => ({ ...block(zone.cidr), id: zone.id })).sort((a,b) => a.start - b.start);
  for (let i = 1; i < ranges.length; i += 1) {
    insist(ranges[i-1].end < ranges[i].start, 'overlap', `网段 ${ranges[i-1].id} 与 ${ranges[i].id} 重叠`);
  }
}
