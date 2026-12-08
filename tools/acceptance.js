import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const root = mkdtempSync(join(tmpdir(),'fieldnet-demo-'));
const cli = fileURLToPath(new URL('../fieldnet/cli.js',import.meta.url));
const field = JSON.parse(readFileSync(new URL('../examples/field.json',import.meta.url),'utf8'));
const base = Date.UTC(2026,11,8,9);
const now = ms => ['--now',String(base+ms)];

function input(name, value) {
  const path = join(root,name+'.json');
  writeFileSync(path,JSON.stringify(value));
  return ['--input',path];
}

function call(action, ...args) {
  const result = spawnSync(process.execPath,[cli,action,...args],{encoding:'utf8'});
  if (result.error) throw result.error;
  return result;
}

function run(action, ...args) {
  const result = call(action,...args);
  assert.equal(result.status,0,result.stderr);
  return JSON.parse(result.stdout);
}

function key(label) {
  const files = run('keygen','--path',join(root,label+'-key'));
  return { ...files, key: JSON.parse(readFileSync(files.publicFile,'utf8')).publicKey };
}

function exercise() {
  const id = ['--id','close-visitors'];
  const central = ['--db',join(root,'desk.sqlite')];
  const authority = key('desk');
  const auth = ['--key',authority.privateFile];
  const gateways = ['field','office'].map(id => ({ id, ...key(id), db:['--db',join(root,id+'.sqlite')] }));
  const alarm = field.essential[0];
  const retired = { from:'visitor',to:'pump',service:'monitor' };
  const opened = { from:'staff',to:'pump',service:'monitor' };
  run('init',...central,...now(0),...input('site',{authority:authority.key,
    inventory:{...field,gateways:gateways.map(({ id,key })=>({id,key}))},
    initial:{allow:[retired,alarm]}}));
  for (const gateway of gateways) {
    const profile = run('profile',...central,'--gateway',gateway.id,...auth);
    const trust = input('trust-'+gateway.id,{authority:authority.key,gateway:gateway.id,device:gateway.key}).at(-1);
    run('gateway-init',...gateway.db,'--trust',trust,...now(0),...input('profile-'+gateway.id,profile));
  }
  const during = (gateway, flow) => run('gateway-test',...gateway.db,...input('flow-packet',flow)).verdict;
  const staffPacket = {source:'198.51.100.5',destination:'192.0.2.15',protocol:'tcp',port:8443};
  const guestPacket = {...staffPacket,source:'192.0.2.155'};
  const alarmPacket = { source:'192.0.2.15',destination:'198.51.100.5',protocol:'udp',port:3001 };
  const plan = run('draft',...central,...now(1),...input('plan',{ id:'close-visitors',target:{allow:[alarm,opened]} }));
  run('start',...central,...id,...auth,...now(2),'--hash',plan.review.reviewHash);
  assert.equal(during(gateways[0],guestPacket),'allow');
  function transform(gateway, phase, ms) {
    const command = run('command',...central,...id,'--phase',phase,'--gateway',gateway.id);
    return run('gateway-apply',...gateway.db,'--key',gateway.privateFile,...now(ms),...input('wave-'+gateway.id,command));
  }
  const first = transform(gateways[0],'restrict',3);
  run('receipt',...central,...now(4),...input('first',first.receipt));
  assert.equal(during(gateways[0],guestPacket),'deny');
  assert.equal(during(gateways[1],staffPacket),'deny');
  const premature = call('decide',...central,...id,...auth,'--phase','grant',...now(5));
  assert.equal(premature.status,1);
  assert.match(premature.stderr,/awaiting_receipts/u);
  const second = transform(gateways[1],'restrict',6);
  const request = run('ask',...central,'--gateway','office',...now(7));
  const proof = run('gateway-proof',...gateways[1].db,'--key',gateways[1].privateFile,
    '--hash',request.challenge,...now(8));
  const checked = run('inspect',...central,...now(9),...input('proof',proof));
  assert.equal(checked.result,'waiting_receipt');
  run('receipt',...central,...now(10),...input('second',second.receipt));
  assert.equal(during(gateways[1],guestPacket),'deny');
  for (const gateway of gateways) assert.equal(during(gateway,alarmPacket),'allow');
  run('decide',...central,...id,...auth,'--phase','grant',...now(11));
  for (const gateway of gateways) {
    const final = transform(gateway,'grant',12);
    run('receipt',...central,...now(13),...input('final-'+gateway.id,final.receipt));
  }
  const result = run('status',...central,...id);
  assert.equal(result.state,'complete');
  assert.equal(run('flow',...central,...input('new-flow',opened)).lastConfirmedPath,'allow');
  assert.equal(run('flow',...central,...input('old-flow',retired)).lastConfirmedPath,'deny');
  for (const gateway of gateways) {
    assert.equal(during(gateway,staffPacket),'allow');
    assert.equal(during(gateway,alarmPacket),'allow');
  }
  assert.equal(run('audit',...central).ok,true);
  process.stdout.write(JSON.stringify({state:result.state,heldForMissingReceipt:checked.result,acknowledged:result.edges.length,
    alarm:'preserved',guest:'revoked',staff:'allowed'})+'\n');
}

try {
  exercise();
} finally {
  rmSync(root,{recursive:true,force:true});
}
