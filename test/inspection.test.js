import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest } from '../fieldnet/contract.js';
import { audit } from '../fieldnet/release/audit.js';
import { importInspection, inspectionStatus, requestInspection } from '../fieldnet/release/inspection.js';
import { controller } from '../fieldnet/release/store.js';
import { readEvents } from '../fieldnet/release/readiness.js';
import { acceptReceipt, chooseFinal } from '../fieldnet/release/rollout.js';
import { localProof, localState, device, testLocal } from '../fieldnet/gateway/local.js';
import { seal } from '../fieldnet/trust.js';
import { packet, setup, rejected, start, ackOn, applyOn, time } from './fixture.js';

test('快照挑战必须匹配网关并在窗口内提交；旧观察无法冒充新挑战',t => {
  const ctx=setup(t);
  const ask=requestInspection(ctx.control,'field',time(1),1000);
  const wrong=localProof(ctx.gateways.office,ask.challenge,ctx.keys.office.privateKey,time(3));
  assert.throws(() => importInspection(ctx.control,wrong,time(4)),rejected('binding'));
  const earlier=localProof(ctx.gateways.field,ask.challenge,ctx.keys.field.privateKey,time());
  assert.throws(() => importInspection(ctx.control,earlier,time(4)),rejected('inspection_time'));
  const proof=localProof(ctx.gateways.field,ask.challenge,ctx.keys.field.privateKey,time(4));
  assert.throws(() => importInspection(ctx.control,proof,time(1001)),rejected('inspection_time'));
  assert.equal(inspectionStatus(ctx.control,ask.challenge,time(1001)).status,'expired');
  const accepted=importInspection(ctx.control,proof,time(5));
  assert.equal(accepted.result,'confirmed');
  assert.equal(importInspection(ctx.control,proof,time(2000)).replayed,true);
  const next=requestInspection(ctx.control,'field',time(10),1000);
  assert.equal(inspectionStatus(ctx.control,next.challenge,time(11)).status,'waiting');
  assert.notEqual(next.challenge,ask.challenge);
  assert.equal(importInspection(ctx.control,proof,time(12)).replayed,true);
  assert.equal(inspectionStatus(ctx.control,next.challenge,time(12)).proof,null);
});

test('实际加载但回执仍在途时可检查其状态，先到正式回执后原挑战会变旧',t => {
  const ctx=setup(t);
  const id=start(ctx);
  const {receipt}=applyOn(ctx,id,'restrict','office',3);
  const check=requestInspection(ctx.control,'office',time(4));
  const proof=localProof(ctx.gateways.office,check.challenge,ctx.keys.office.privateKey,time(5));
  assert.equal(importInspection(ctx.control,proof,time(6)).result,'waiting_receipt');
  const next=requestInspection(ctx.control,'office',time(7));
  const observed=localProof(ctx.gateways.office,next.challenge,ctx.keys.office.privateKey,time(8));
  acceptReceipt(ctx.control,receipt,time(9));
  assert.equal(importInspection(ctx.control,observed,time(10)).result,'changed_since_request');
  const fresh=requestInspection(ctx.control,'office',time(11));
  const freshProof=localProof(ctx.gateways.office,fresh.challenge,ctx.keys.office.privateKey,time(12));
  assert.equal(importInspection(ctx.control,freshProof,time(13)).result,'confirmed');
  const events=readEvents(ctx.control,{limit:2});
  assert.equal(events.next,2);
  assert.equal(readEvents(ctx.control,{after:events.next}).rows[0].kind,'wave_issued');
});

test('状态见证度量本地实际规则，完整性异常保持默认拒绝并可定位',t => {
  const ctx=setup(t,{durable:true});
  const ask=requestInspection(ctx.control,'field',time(1));
  ctx.gateways.field.exec("UPDATE local SET rules='[]'");
  assert.throws(() => testLocal(ctx.gateways.field,packet.alarm),rejected('local_integrity'));
  const proof=localProof(ctx.gateways.field,ask.challenge,ctx.keys.field.privateKey,time(2));
  assert.equal(proof.body.hash,digest([]));
  assert.notEqual(proof.body.hash,localState(ctx.gateways.field).hash);
  const result=importInspection(ctx.control,proof,time(3));
  assert.equal(result.result,'mismatch');
  assert.equal(inspectionStatus(ctx.control,ask.challenge,time(4)).status,'mismatch');
  const changed=seal('proof',{...proof.body,hash:'a'.repeat(64)},ctx.keys.field.privateKey,ctx.keys.field.publicKey);
  assert.throws(() => importInspection(ctx.control,changed,time(4)),rejected('inspection_conflict'));
});

test('审计识别指令投影错位、回执错配和归账前沿被更换',t => {
  const ctx=setup(t);
  const id=start(ctx);
  for (const edge of ['office','field']) ackOn(ctx,id,'restrict',edge,3);
  chooseFinal(ctx.control,id,'grant',ctx.keys.desk.privateKey,time(4));
  for (const edge of ['field','office']) ackOn(ctx,id,'grant',edge,5);
  assert.deepEqual(audit(ctx.control),{ok:true,issues:[],commands:4,plans:1});
  ctx.control.prepare("UPDATE commands SET received=? WHERE gateway='field' AND sequence=2").run(time(4));
  assert.ok(audit(ctx.control).issues.some(issue=>issue.code==='receipt_index'));
  ctx.control.prepare("UPDATE edges SET hash=? WHERE id='field'").run('a'.repeat(64));
  assert.ok(audit(ctx.control).issues.some(issue=>issue.code==='edge_head'));
  ctx.control.prepare("UPDATE commands SET prior=? WHERE gateway='office' AND sequence=2").run('b'.repeat(64));
  const codes=audit(ctx.control).issues.map(i=>i.code);
  assert.ok(codes.includes('command_index'));
  assert.ok(codes.includes('sequence_chain'));
  assert.ok(codes.includes('wrong_wave'));
});

test('存储角色和写时钟隔离，校验失败不破坏旧材料',t => {
  const ctx=setup(t,{durable:true});
  assert.throws(() => controller(ctx.path('field')),rejected('database'));
  assert.throws(() => device(ctx.path('desk')),rejected('database'));
  requestInspection(ctx.control,'field',time(100));
  assert.throws(() => requestInspection(ctx.control,'office',time(50)),rejected('clock_backwards'));
  assert.equal(audit(ctx.control).ok,true);
});

test('裸签名见证不能作为加载回执，检查与归账维持独立证据语义',t => {
  const ctx=setup(t);
  const id=start(ctx);
  const first=applyOn(ctx,id,'restrict','field',3).receipt;
  const draft=requestInspection(ctx.control,'field',time(4));
  const proof=localProof(ctx.gateways.field,draft.challenge,ctx.keys.field.privateKey,time(5));
  assert.throws(() => acceptReceipt(ctx.control,proof,time(6)),rejected('input'));
  assert.equal(importInspection(ctx.control,proof,time(6)).result,'waiting_receipt');
  assert.throws(() => chooseFinal(ctx.control,id,'grant',ctx.keys.desk.privateKey,time(7)),rejected('awaiting_receipts'));
  acceptReceipt(ctx.control,first,time(7));
  assert.equal(inspectionStatus(ctx.control,draft.challenge,time(8)).status,'waiting_receipt');
  assert.equal(audit(ctx.control).ok,true);
});
