import { digest, exact, insist, name, stable, timestamp } from '../contract.js';
import { transaction } from '../db.js';
import { buildMatrix } from '../topology/compile.js';
import { inventory, locateGateway } from '../topology/inventory.js';
import { publicIdentity, seal } from '../trust.js';
import { event, readControl } from './store.js';

export function initializeController(db, input, when) {
  timestamp(when);
  exact(input, ['authority','inventory','initial'], '控制端装机材料');
  publicIdentity(input.authority);
  const topology = inventory(input.inventory);
  insist(topology.gateways.every(gateway => gateway.key !== input.authority), 'key', '控制端与实际网关不能共用密钥');
  const initial = buildMatrix(topology, input.initial);
  const topologyHash = digest(topology);
  const initialHash = digest(initial.policy);
  return transaction(db, () => {
    const previous = db.prepare('SELECT authority,topology_hash,original_policy FROM control').get();
    if (previous) {
      insist(previous.authority === input.authority && previous.topology_hash === topologyHash
        && digest(JSON.parse(previous.original_policy)) === initialHash,
      'existing_config', '控制端已安装不同环境');
      return { topologyHash, initialHash, replayed: true };
    }
    db.prepare('INSERT INTO control VALUES(1,?,?,?,?,?,?,NULL)')
      .run(input.authority, stable(topology), topologyHash, stable(initial.policy), stable(initial.policy), when);
    const add = db.prepare('INSERT INTO edges VALUES(?,0,?)');
    for (const gateway of initial.gateways) add.run(gateway.id, gateway.hash);
    event(db, when, 'initialized', { topologyHash, initialHash });
    return { topologyHash, initialHash, replayed: false };
  });
}

export function provisioning(db, id, key) {
  name(id, '网关');
  const control = readControl(db);
  const recipient = locateGateway(control.topology, id);
  const boot = buildMatrix(control.topology, control.original_policy).gateways.find(gateway => gateway.id === id);
  return seal('profile', {
    gateway: id, authority: control.authority, device: recipient.key,
    inventory: control.topology_hash, hash: boot.hash, rules: boot.rules
  }, key, control.authority);
}
