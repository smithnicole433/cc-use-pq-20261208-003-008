import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { digest } from '../fieldnet/contract.js';
import { acceptReceipt, chooseFinal, issuedCommand, startRelease } from '../fieldnet/release/rollout.js';
import { controller } from '../fieldnet/release/store.js';
import { draft, reviewQueue } from '../fieldnet/release/review.js';
import { apply, configure, device, testLocal } from '../fieldnet/gateway/local.js';
import { commandEvidence, pendingCommands } from '../fieldnet/release/dispatch-list.js';
import { localActivity, storedReceipt } from '../fieldnet/gateway/history.js';
import { readEvents, releaseStatus, flowStatus } from '../fieldnet/release/readiness.js';
import { collect } from '../fieldnet/release/batch.js';
import { audit } from '../fieldnet/release/audit.js';
import { seal } from '../fieldnet/trust.js';
import { alarm, guest, staff, packet, rejected, setup, start, applyOn, ackOn, time } from './fixture.js';

test('双网关收紧后方可开放，最晚回执之前仍沿原批准策略记录', t => {
  const ctx = setup(t);
  const id = start(ctx);
  const first = applyOn(ctx,id,'restrict','field',3);
  assert.equal(testLocal(ctx.gateways.field,packet.guest).verdict,'deny');
  assert.equal(testLocal(ctx.gateways.office,packet.guest).verdict,'allow');
  assert.equal(acceptReceipt(ctx.control,first.receipt,time(4)).state,'restrict');
  assert.throws(() => chooseFinal(ctx.control,id,'grant',ctx.keys.desk.privateKey,time(5)),rejected('awaiting_receipts'));
  assert.throws(() => issuedCommand(ctx.control,id,'grant','field'),rejected('not_issued'));
  ackOn(ctx,id,'restrict','office',6);
  assert.equal(flowStatus(ctx.control,guest).lastConfirmedPath,'deny');
  chooseFinal(ctx.control,id,'grant',ctx.keys.desk.privateKey,time(7));
  ackOn(ctx,id,'grant','office',8);
  assert.equal(flowStatus(ctx.control,staff).approved,false);
  assert.equal(flowStatus(ctx.control,staff).lastConfirmedPath,'deny');
  assert.equal(releaseStatus(ctx.control,id).state,'grant');
  assert.equal(ackOn(ctx,id,'grant','field',9).state,'complete');
  assert.equal(flowStatus(ctx.control,staff).approved,true);
  assert.equal(flowStatus(ctx.control,staff).lastConfirmedPath,'allow');
  assert.equal(flowStatus(ctx.control,alarm).lastConfirmedPath,'allow');
  assert.equal(audit(ctx.control).ok,true);
});

test('撤回已收紧计划走独立恢复，旧收紧命令重发不改变已完成前沿', t => {
  const ctx = setup(t,{durable:true});
  const id = start(ctx);
  const restrict = issuedCommand(ctx.control,id,'restrict','office');
  const first = applyOn(ctx,id,'restrict','office',4);
  acceptReceipt(ctx.control,first.receipt,time(4));
  ackOn(ctx,id,'restrict','field',5);
  assert.throws(() => chooseFinal(ctx.control,id,'restore',ctx.keys.foreign.privateKey,time(6)),rejected('key'));
  chooseFinal(ctx.control,id,'restore',ctx.keys.desk.privateKey,time(6));
  assert.throws(() => chooseFinal(ctx.control,id,'grant',ctx.keys.desk.privateKey,time(6)),rejected('phase_conflict'));
  ackOn(ctx,id,'restore','field',7);
  const last = applyOn(ctx,id,'restore','office',7);
  ctx.close(ctx.gateways.office);
  ctx.gateways.office = ctx.keep(device(ctx.path('office')));
  const replay = apply(ctx.gateways.office,restrict,ctx.keys.office.privateKey,time(8));
  assert.deepEqual(replay,{...first,replayed:true});
  assert.equal(testLocal(ctx.gateways.office,packet.guest).verdict,'allow');
  assert.equal(testLocal(ctx.gateways.office,packet.staff).verdict,'deny');
  const stored = storedReceipt(ctx.gateways.office,{sequence:2,changeHash:last.receipt.body.changeHash});
  assert.deepEqual(stored,last.receipt);
  assert.equal(acceptReceipt(ctx.control,stored,time(9)).state,'restored');
  assert.equal(flowStatus(ctx.control,guest).approved,true);
  assert.equal(audit(ctx.control).ok,true);
});

test('网关拒绝调错目标、倒序、伪前沿和权限扩张，失败后能继续正确序列', t => {
  const ctx = setup(t);
  const id = start(ctx);
  const valid = issuedCommand(ctx.control,id,'restrict','field');
  const { body } = valid;
  const resign = changes => seal('change',{...body,...changes},ctx.keys.desk.privateKey,ctx.keys.desk.publicKey);
  assert.throws(() => apply(ctx.gateways.office,valid,ctx.keys.office.privateKey,time(4)),rejected('binding'));
  assert.throws(() => apply(ctx.gateways.field,resign({sequence:2}),ctx.keys.field.privateKey,time(4)),rejected('head_conflict'));
  assert.throws(() => apply(ctx.gateways.field,resign({prior:'a'.repeat(64)}),ctx.keys.field.privateKey,time(4)),rejected('head_conflict'));
  assert.throws(() => apply(ctx.gateways.field,resign({phase:'grant'}),ctx.keys.field.privateKey,time(4)),rejected('phase'));
  assert.throws(() => apply(ctx.gateways.field,valid,ctx.keys.field.privateKey,time(1)),rejected('clock_backwards'));
  const fake = [{
    id:'staff/pump/monitor', source:'198.51.100.0/24',destination:'192.0.2.0/25',protocol:'tcp',port:8443
  }];
  assert.throws(() => apply(ctx.gateways.field,resign({rules:fake,hash:digest(fake)}),ctx.keys.field.privateKey,time(4)),
    rejected('restriction_expands'));
  assert.throws(() => apply(ctx.gateways.field,{...valid,signature:'X'},ctx.keys.field.privateKey,time(4)),rejected('signature'));
  assert.equal(testLocal(ctx.gateways.field,packet.guest).verdict,'allow');
  const applied = apply(ctx.gateways.field,valid,ctx.keys.field.privateKey,time(4));
  assert.equal(applied.receipt.body.sequence,1);
  assert.throws(() => apply(ctx.gateways.field,resign({issuedAt:time(3)}),ctx.keys.field.privateKey,time(5)),
    rejected('sequence_conflict'));
});

test('收据批次独立验证目的、签名和精确指令；合法重传不重复提交', t => {
  const ctx = setup(t,{durable:true});
  const id=start(ctx);
  const {receipt} = applyOn(ctx,id,'restrict','field',3);
  const wrongSigner = seal('receipt',receipt.body,ctx.keys.office.privateKey,ctx.keys.office.publicKey);
  const changed = {...receipt.body,changeHash:'1'.repeat(64)};
  const wrongBinding = seal('receipt',changed,ctx.keys.field.privateKey,ctx.keys.field.publicKey);
  assert.throws(() => acceptReceipt(ctx.control,receipt,time(2)),rejected('receipt_time'));
  const result = collect(ctx.control,{receipts:[wrongSigner,{},receipt,wrongBinding,receipt]},time(6));
  assert.deepEqual(result.rejected.map(item=>[item.index,item.code]),[[0,'signature'],[1,'input'],[3,'binding']]);
  assert.deepEqual(result.accepted.map(item=>[item.index,item.replayed]),[[2,false],[4,true]]);
  ctx.close(ctx.control);
  ctx.control = ctx.keep(controller(ctx.path('desk')));
  assert.equal(acceptReceipt(ctx.control,receipt,time(7)).replayed,true);
  assert.equal(readEvents(ctx.control,{id}).rows.filter(e=>e.kind==='acknowledged').length,1);
  const captured = commandEvidence(ctx.control,id,'field','restrict');
  assert.deepEqual(captured.receipt,receipt);
  assert.equal(captured.receivedAt,time(6));
});

test('待发翻页继续取得同一签发，恢复后只待剩余网关', t => {
  const ctx = setup(t);
  const id=start(ctx);
  const first=pendingCommands(ctx.control,{limit:1});
  assert.equal(first.active,id);
  assert.equal(first.items.length,1);
  const second=pendingCommands(ctx.control,{after:first.next});
  assert.equal(second.items.length,1);
  assert.notEqual(first.items[0].gateway,second.items[0].gateway);
  const forField = pendingCommands(ctx.control,{gateway:'field'});
  const instruction = forField.items[0].signedChange;
  assert.deepEqual(instruction,issuedCommand(ctx.control,id,'restrict','field'));
  ackOn(ctx,id,'restrict','field',3);
  assert.deepEqual(pendingCommands(ctx.control,{gateway:'field'}).items,[]);
  assert.deepEqual(pendingCommands(ctx.control).items.map(x=>x.gateway),['office']);
  assert.throws(() => pendingCommands(ctx.control,{gateway:'unknown'}),rejected('unknown_gateway'));
  assert.equal(localActivity(ctx.gateways.field,{limit:1}).items[0].plan,id);
  assert.throws(() => storedReceipt(ctx.gateways.field,{sequence:1,changeHash:'a'.repeat(64)}),rejected('unknown_receipt'));
});

test('网关写入回执出现错误时配置前沿和本地历史同时回滚', t => {
  const ctx = setup(t);
  const id=start(ctx);
  const local=ctx.gateways.field;
  local.exec("CREATE TRIGGER interrupt BEFORE INSERT ON applied BEGIN SELECT raise(ABORT,'receipt interruption'); END");
  assert.throws(() => applyOn(ctx,id,'restrict','field',4),/receipt interruption/u);
  assert.equal(testLocal(local,packet.guest).verdict,'allow');
  assert.equal(localActivity(local).headSequence,0);
  local.exec('DROP TRIGGER interrupt');
  assert.equal(applyOn(ctx,id,'restrict','field',5).receipt.body.sequence,1);
  assert.equal(testLocal(local,packet.guest).verdict,'deny');
});

test('控制端指令第二份写失败后整波回滚，时钟和占用槽可重试', t => {
  const ctx = setup(t);
  const pending=draft(ctx.control,{id:'test',target:{allow:[staff,alarm]}},time(1));
  const action=now => startRelease(ctx.control,'test',pending.review.reviewHash,ctx.keys.desk.privateKey,time(now));
  ctx.control.exec("CREATE TRIGGER interrupt BEFORE INSERT ON commands WHEN NEW.gateway='office' BEGIN SELECT raise(ABORT,'wave interruption'); END");
  assert.throws(() => action(10),/wave interruption/u);
  assert.equal(pendingCommands(ctx.control).active,null);
  assert.equal(releaseStatus(ctx.control,'test').state,'draft');
  assert.deepEqual(releaseStatus(ctx.control,'test').edges,[]);
  ctx.control.exec('DROP TRIGGER interrupt');
  assert.equal(action(4).state,'restrict');
  assert.equal(pendingCommands(ctx.control).items.length,2);
});

test('已完成变更会使其他旧基线审核失效，重新初始化不重置网关', t => {
  const ctx=setup(t);
  const id=start(ctx);
  const second = draft(ctx.control,{id:'old-base',target:{allow:[alarm]}},time(3));
  assert.throws(() => startRelease(ctx.control,second.id,second.review.reviewHash,ctx.keys.desk.privateKey,time(4)),rejected('busy_plan'));
  for (const g of ['field','office']) ackOn(ctx,id,'restrict',g,5);
  chooseFinal(ctx.control,id,'grant',ctx.keys.desk.privateKey,time(6));
  for (const g of ['field','office']) ackOn(ctx,id,'grant',g,7);
  assert.equal(configure(ctx.gateways.field,ctx.profiles.field,ctx.trusts.field,time(8)).sequence,2);
  assert.equal(testLocal(ctx.gateways.field,packet.guest).verdict,'deny');
  assert.throws(() => startRelease(ctx.control,second.id,second.review.reviewHash,ctx.keys.desk.privateKey,time(8)),rejected('stale_plan'));
  const queue = reviewQueue(ctx.control);
  assert.deepEqual(queue.items.map(x=>[x.id,x.eligible,x.canStart]),[['old-base',false,false]]);
});

function launch(...args) {
  return new Promise((resolve,reject) => {
    const source=fileURLToPath(new URL('../fieldnet/cli.js',import.meta.url));
    const child=spawn(process.execPath,[source,...args]);
    let stderr='';
    child.stderr.setEncoding('utf8').on('data',part=>{stderr+=part;});
    child.stdout.resume();
    child.once('error',reject);
    child.once('close',status=>resolve({status,stderr}));
  });
}

test('两个独立进程审批不同计划时只允许一个占用在线发布槽',async t => {
  const ctx=setup(t,{durable:true});
  const first=draft(ctx.control,{id:'alpha',target:{allow:[alarm,staff]}},time(1));
  const second=draft(ctx.control,{id:'beta',target:{allow:[alarm]}},time(2));
  const keyPath=join(ctx.root,'key.json');
  writeFileSync(keyPath,JSON.stringify({privateKey:ctx.keys.desk.privateKey}),{mode:0o600});
  const result=await Promise.all([first,second].map(row=>launch('start','--db',ctx.path('desk'),'--id',row.id,
    '--hash',row.review.reviewHash,'--key',keyPath,'--now',String(time(3)))));
  assert.deepEqual(result.map(x=>x.status).sort(),[0,1],JSON.stringify(result));
  assert.match(result.find(x=>x.status===1).stderr,/busy_plan/u);
  assert.equal(pendingCommands(ctx.control).items.length,2);
  assert.equal(audit(ctx.control).ok,true);
});

test('恢复后可办理下一计划，旧的终局回执不会改变新一轮的归账前沿',t => {
  const ctx=setup(t,{durable:true});
  const first=start(ctx);
  for (const g of ['field','office']) ackOn(ctx,first,'restrict',g,3);
  chooseFinal(ctx.control,first,'restore',ctx.keys.desk.privateKey,time(4));
  const old = applyOn(ctx,first,'restore','field',5).receipt;
  acceptReceipt(ctx.control,old,time(5));
  ackOn(ctx,first,'restore','office',6);
  const second=start(ctx,'change-b',7);
  assert.equal(issuedCommand(ctx.control,second,'restrict','field').body.sequence,3);
  assert.equal(acceptReceipt(ctx.control,old,time(9)).replayed,true);
  assert.equal(pendingCommands(ctx.control).items.length,2);
  for (const g of ['field','office']) ackOn(ctx,second,'restrict',g,10);
  chooseFinal(ctx.control,second,'grant',ctx.keys.desk.privateKey,time(11));
  for (const g of ['field','office']) ackOn(ctx,second,'grant',g,12);
  const local=localActivity(ctx.gateways.field,{after:2,limit:1});
  assert.equal(local.headSequence,4);
  assert.equal(local.items[0].phase,'restrict');
  assert.equal(local.next,3);
  assert.equal(localActivity(ctx.gateways.field,{after:local.next}).items[0].phase,'grant');
  assert.equal(releaseStatus(ctx.control,second).state,'complete');
  assert.deepEqual(audit(ctx.control),{ok:true,issues:[],commands:8,plans:2});
});
