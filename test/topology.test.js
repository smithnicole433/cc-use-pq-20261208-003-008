import assert from 'node:assert/strict';
import { test } from 'node:test';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { digest, readFile } from '../fieldnet/contract.js';
import { block, contains, ipv4 } from '../fieldnet/topology/address.js';
import { inventory } from '../fieldnet/topology/inventory.js';
import { buildMatrix, compileChange, readPacket, readRules, roomFor } from '../fieldnet/topology/compile.js';
import { explainAt } from '../fieldnet/topology/explain.js';
import { preview, draft, reviewQueue, withdrawDraft } from '../fieldnet/release/review.js';
import { initializeController } from '../fieldnet/release/boot.js';
import { flowStatus, planContinuity } from '../fieldnet/release/readiness.js';
import { startRelease } from '../fieldnet/release/rollout.js';
import { audit } from '../fieldnet/release/audit.js';
import { alarm, guest, staff, packet, rejected, setup, time, ackOn } from './fixture.js';

test('拓扑边界支持文档地址且禁止跨区重叠和别名解析', t => {
  const ctx = setup(t);
  const topology = inventory(ctx.seed.inventory);
  assert.equal(topology.zones[0].id,'pump');
  assert.equal(contains(block('192.0.2.0/25'),ipv4('192.0.2.127')),true);
  assert.equal(contains(block('192.0.2.0/25'),ipv4('192.0.2.128')),false);
  assert.throws(() => ipv4('192.00.02.1'),rejected('address'));
  assert.throws(() => block('192.0.2.64/25'),rejected('address'));
  assert.throws(() => block('10.0.0.0/24'),rejected('address'));
  const overlapping = structuredClone(ctx.seed.inventory);
  overlapping.zones.find(z=>z.id==='visitor').cidr='192.0.2.64/26';
  assert.throws(() => inventory(overlapping),rejected('overlap'));
  const duplicated = structuredClone(ctx.seed.inventory);
  duplicated.gateways[1].key=duplicated.gateways[0].key;
  assert.throws(() => inventory(duplicated),rejected('duplicate'));
  const badPath = structuredClone(ctx.seed.inventory);
  badPath.paths[0].via=['office','office'];
  assert.throws(() => inventory(badPath),rejected('duplicate'));
});

test('编译只使用明确的有向路径和传输服务，保留必需告警', t => {
  const ctx = setup(t);
  const topology = inventory(ctx.seed.inventory);
  const matrix = compileChange(topology,{allow:[guest,alarm]},{allow:[staff,alarm]});
  assert.deepEqual(matrix.added,[staff]);
  assert.deepEqual(matrix.removed,[guest]);
  assert.deepEqual(matrix.restrictive.policy.allow,[alarm]);
  for (const entry of matrix.restrictive.gateways) {
    assert.equal(entry.rules.length,1);
    assert.equal(roomFor(entry.rules,packet.alarm).id,'pump/staff/alarm');
    assert.equal(roomFor(entry.rules,packet.staff),undefined);
    assert.equal(roomFor(entry.rules,packet.guest),undefined);
  }
  assert.throws(() => buildMatrix(topology,{allow:[staff]}),rejected('essential_unavailable'));
  assert.throws(() => buildMatrix(topology,{allow:[alarm,{from:'pump',to:'visitor',service:'monitor'}]}),rejected('unknown_flow'));
  assert.throws(() => buildMatrix(topology,{allow:[alarm,alarm]}),rejected('duplicate'));
  assert.throws(() => readPacket({...packet.alarm,protocol:'icmp'}),rejected('input'));
  assert.throws(() => readRules([...matrix.target.gateways[0].rules].reverse()),rejected('rule_order'));
});

test('审核指纹固定目标和基线，权限项顺序不影响已批准策略', t => {
  const ctx = setup(t);
  const target = {allow:[staff,alarm]};
  const proposed = preview(ctx.control,target);
  const again = preview(ctx.control,{allow:[alarm,staff]});
  assert.equal(proposed.reviewHash,again.reviewHash);
  assert.equal(proposed.targetHash,digest({allow:[alarm,staff]}));
  assert.equal(proposed.gateways[0].removed,1);
  assert.equal(proposed.gateways[0].added,1);
  const release = draft(ctx.control,{id:'change',target},time(1));
  assert.equal(release.review.reviewHash,proposed.reviewHash);
  assert.equal(draft(ctx.control,{id:'change',target:{allow:[alarm,staff]}},time(2)).replayed,true);
  assert.throws(() => draft(ctx.control,{id:'change',target:{allow:[alarm]}},time(3)),rejected('plan_conflict'));
  assert.throws(() => startRelease(ctx.control,'change','a'.repeat(64),ctx.keys.desk.privateKey,time(3)),rejected('review_conflict'));
  const continuous = planContinuity(ctx.control,'change');
  assert.deepEqual(continuous.essential,[{id:'pump/staff/alarm',base:true,restricted:true,target:true}]);
  assert.deepEqual(continuous.pathsAdded[0].via,['office','field']);
});

test('路径解释按实际方向汇总各跳，不把待审目标当成现行放行', t => {
  const ctx = setup(t);
  const draftResult = draft(ctx.control,{id:'later',target:{allow:[alarm,staff]}},time(1));
  const recalled = explainAt(ctx.control,packet.staff,'later');
  assert.equal(recalled.reported.verdict,'deny');
  assert.equal(recalled.reported.firstDeny,'office');
  assert.deepEqual(recalled.route.via,['office','field']);
  assert.equal(recalled.preview.final.verdict,'allow');
  assert.equal(explainAt(ctx.control,{...packet.staff,port:8444}).approved.reason,'unknown_service');
  const unknown = {...packet.staff,source:'198.51.100.8',destination:'203.0.113.1'};
  assert.equal(explainAt(ctx.control,unknown).reported.reason,'unregistered_address');
  startRelease(ctx.control,'later',draftResult.review.reviewHash,ctx.keys.desk.privateKey,time(2));
  ackOn(ctx,'later','restrict','field',3);
  const guestPlan = flowStatus(ctx.control,guest);
  assert.deepEqual(guestPlan.edges.map(x=>[x.gateway,x.acknowledged]),[['office',true],['field',false]]);
  assert.equal(guestPlan.lastConfirmedPath,'deny');
  assert.equal(guestPlan.approved,true);
  assert.equal(guestPlan.mayHaveUnreportedChanges,true);
  assert.equal(flowStatus(ctx.control,alarm).lastConfirmedPath,'allow');
});

test('草稿撤回须匹配审批，已有有效变更不能用撤草稿绕过阶段约束', t => {
  const ctx = setup(t);
  const first = draft(ctx.control,{id:'alpha',target:{allow:[alarm,staff]}},time(1));
  const another = draft(ctx.control,{id:'beta',target:{allow:[alarm]}},time(2));
  const head = reviewQueue(ctx.control,{limit:1});
  assert.equal(head.items[0].id,'alpha');
  assert.equal(head.next,'alpha');
  assert.equal(reviewQueue(ctx.control,{after:head.next}).items[0].reviewHash,another.review.reviewHash);
  assert.throws(() => withdrawDraft(ctx.control,'alpha',another.review.reviewHash,time(4)),rejected('review_conflict'));
  const result = withdrawDraft(ctx.control,'alpha',first.review.reviewHash,time(3));
  assert.equal(result.state,'withdrawn');
  assert.equal(withdrawDraft(ctx.control,'alpha',first.review.reviewHash,time(4)).replayed,true);
  assert.throws(() => startRelease(ctx.control,'alpha',first.review.reviewHash,ctx.keys.desk.privateKey,time(4)),rejected('phase_conflict'));
  startRelease(ctx.control,'beta',another.review.reviewHash,ctx.keys.desk.privateKey,time(5));
  assert.throws(() => withdrawDraft(ctx.control,'beta',another.review.reviewHash,time(6)),rejected('phase_conflict'));
  assert.deepEqual(reviewQueue(ctx.control).items,[]);
  assert.equal(audit(ctx.control).ok,true);
});

test('装机配置需要独立身份，输入拒绝重复 JSON 字段和非 UTF-8', t => {
  const ctx = setup(t,{durable:true});
  assert.equal(initializeController(ctx.control,ctx.seed,time()).replayed,true);
  assert.throws(() => initializeController(ctx.control,{...ctx.seed,initial:{allow:[alarm]}},time()),rejected('existing_config'));
  const path=join(ctx.root,'data.json');
  writeFileSync(path,'{"a":1,"\\u0061":2}');
  assert.throws(() => readFile(path),rejected('json'));
  writeFileSync(path,Buffer.from([255]));
  assert.throws(() => readFile(path),rejected('json'));
  writeFileSync(path,' '.repeat(50));
  assert.throws(() => readFile(path,40),rejected('file'));
  writeFileSync(path,'{"x":[{"id":1},{"id":2}]}');
  assert.equal(readFile(path).x.length,2);
});
