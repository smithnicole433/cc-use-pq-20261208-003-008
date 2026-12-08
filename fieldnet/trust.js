import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { DeskError, exact, insist, stable } from './contract.js';

function encode(key) {
  return key.export({ type: 'spki', format: 'der' }).toString('base64');
}

export function identity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { publicKey: encode(publicKey), privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}

export function publicIdentity(value) {
  insist(typeof value === 'string' && /^[A-Za-z0-9+/]{59}=$/u.test(value), 'key', '公钥需为规范 SPKI');
  let key;
  try {
    key = createPublicKey({ key: Buffer.from(value, 'base64'), type: 'spki', format: 'der' });
  } catch {
    throw new DeskError('key', '公钥不能解析');
  }
  insist(key.asymmetricKeyType === 'ed25519' && encode(key) === value, 'key', '需使用规范 Ed25519 公钥');
  return key;
}

function material(purpose, body) {
  return Buffer.from('fieldnet/v1/' + purpose + '\n' + stable(body), 'utf8');
}

export function seal(purpose, body, pem, expected) {
  let key;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new DeskError('key', '私钥不能解析');
  }
  insist(key.asymmetricKeyType === 'ed25519' && encode(createPublicKey(key)) === expected,
    'key', '私钥与登记身份不符');
  return { body, signature: sign(null, material(purpose, body), key).toString('base64') };
}

export function openSeal(purpose, envelope, expected, parse) {
  exact(envelope, ['body','signature'], '签名凭证');
  parse(envelope.body);
  insist(typeof envelope.signature === 'string' && /^[A-Za-z0-9+/]{85}[AQgw]==$/u.test(envelope.signature),
    'signature', '签名编码不符合要求');
  insist(verify(null, material(purpose, envelope.body), publicIdentity(expected), Buffer.from(envelope.signature, 'base64')),
    'signature', '签名与登记身份或凭证用途不符');
  return envelope.body;
}
