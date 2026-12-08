import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';

export class DeskError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function insist(ok, code, message) {
  if (!ok) throw new DeskError(code, message);
}

export function exact(value, keys, label) {
  insist(value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype,
    'input', `${label} 需要 JSON 对象`);
  insist(Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)),
    'input', `${label} 字段不符合协议`);
  return value;
}

export function name(value, label) {
  insist(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/u.test(value),
    'input', `${label} 需要小写标识`);
  return value;
}

export function whole(value, label, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  insist(Number.isSafeInteger(value) && value >= minimum && value <= maximum,
    'input', `${label} 不在允许的整数范围`);
  return value;
}

export function pick(value, expected, label) {
  insist(expected.includes(value), 'input', `${label} 不在可选值中`);
  return value;
}

export function timestamp(value) {
  return whole(value, 'UTC 毫秒时刻', 1577836800000, 4102444799999);
}

export function hashText(value, label) {
  insist(typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value), 'input', `${label} 需要小写 SHA-256`);
  return value;
}

export function unique(values, max, key, label, min = 0) {
  insist(Array.isArray(values) && values.length >= min && values.length <= max, 'input', `${label} 数量超限`);
  const seen = new Set();
  for (const item of values) {
    const id = key(item);
    insist(!seen.has(id), 'duplicate', `${label} 重复 ${id}`);
    seen.add(id);
  }
  return values;
}

export function sortedBy(values, key) {
  return [...values].sort((a, b) => {
    const x = key(a);
    const y = key(b);
    return x < y ? -1 : Number(x > y);
  });
}

export function stable(value) {
  if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + stable(value[key])).join(',') + '}';
  }
  insist(value === null || typeof value === 'string' || typeof value === 'boolean' || Number.isSafeInteger(value),
    'input', '无法规范编码的值');
  return JSON.stringify(value);
}

export function digest(value) {
  return createHash('sha256').update(stable(value)).digest('hex');
}

function rejectDuplicateKeys(source) {
  const stack = [];
  for (const match of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]]/gsu)) {
    const [token] = match;
    if (token === '[' || token === '{') {
      stack.push(token === '{' ? new Set() : null);
      insist(stack.length <= 32, 'json', 'JSON 嵌套超限');
    } else if (token === ']' || token === '}') {
      stack.pop();
    } else {
      const keys = stack.at(-1);
      let next = match.index + token.length;
      while (/\s/u.test(source[next] ?? '')) next += 1;
      if (keys && source[next] === ':') {
        const key = JSON.parse(token);
        insist(!keys.has(key), 'json', 'JSON 对象含重复字段');
        keys.add(key);
      }
    }
  }
}

export function readFile(path, limit = 4 * 1024 * 1024) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    insist(stat.isFile() && stat.size <= limit, 'file', '文件类型或大小不符合要求');
    const bytes = Buffer.allocUnsafe(stat.size + 1);
    let size = 0;
    while (size < bytes.length) {
      const consumed = readSync(fd, bytes, size, bytes.length - size, null);
      if (consumed === 0) break;
      size += consumed;
    }
    insist(size <= stat.size, 'file', '读取过程中输入文件变大');
    let source, parsed;
    try {
      source = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size));
      parsed = JSON.parse(source);
    } catch {
      throw new DeskError('json', '输入必须为 UTF-8 JSON');
    }
    rejectDuplicateKeys(source);
    return parsed;
  } finally {
    closeSync(fd);
  }
}
