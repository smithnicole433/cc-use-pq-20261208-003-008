import { exact, hashText, insist, name, pick, timestamp, whole, digest } from './contract.js';
import { readRules } from './topology/compile.js';
import { publicIdentity } from './trust.js';

export const phases = ['restrict','grant','restore'];

export function readProfile(body) {
  exact(body, ['gateway','authority','device','inventory','hash','rules'], '装机材料');
  name(body.gateway, '网关');
  publicIdentity(body.authority);
  publicIdentity(body.device);
  hashText(body.inventory, '拓扑摘要');
  hashText(body.hash, '规则摘要');
  readRules(body.rules);
  insist(body.hash === digest(body.rules), 'rules_hash', '装机规则摘要不符');
}

export function readChange(body) {
  exact(body, ['gateway','inventory','plan','phase','sequence','prior','hash','rules','issuedAt'], '网关指令');
  name(body.gateway, '网关');
  hashText(body.inventory, '拓扑摘要');
  name(body.plan, '计划');
  pick(body.phase, phases, '阶段');
  whole(body.sequence, '更新序号', 1);
  hashText(body.prior, '前沿摘要');
  hashText(body.hash, '目标摘要');
  readRules(body.rules);
  timestamp(body.issuedAt);
  insist(body.hash === digest(body.rules), 'rules_hash', '下发规则摘要不符');
}

export function readReceipt(body) {
  exact(body, ['gateway','inventory','plan','phase','sequence','changeHash','hash','appliedAt'], '加载回执');
  name(body.gateway, '网关');
  hashText(body.inventory, '拓扑摘要');
  name(body.plan, '计划');
  pick(body.phase, phases, '阶段');
  whole(body.sequence, '更新序号', 1);
  hashText(body.hash, '规则摘要');
  hashText(body.changeHash, '指令摘要');
  timestamp(body.appliedAt);
}

export function readProof(body) {
  exact(body, ['gateway','inventory','sequence','hash','observedAt','challenge'], '状态见证');
  name(body.gateway, '网关');
  hashText(body.inventory, '拓扑摘要');
  whole(body.sequence, '更新序号');
  hashText(body.hash, '加载规则摘要');
  timestamp(body.observedAt);
  hashText(body.challenge, '核对挑战');
}
