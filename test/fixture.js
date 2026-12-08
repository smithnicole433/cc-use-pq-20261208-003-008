import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { controller } from '../fieldnet/release/store.js';
import { initializeController, provisioning } from '../fieldnet/release/boot.js';
import { draft } from '../fieldnet/release/review.js';
import { acceptReceipt, issuedCommand, startRelease } from '../fieldnet/release/rollout.js';
import { apply, configure, device } from '../fieldnet/gateway/local.js';
import { identity } from '../fieldnet/trust.js';

export const time = (ms=0) => Date.UTC(2026,11,8,9)+ms;
export const rejected = code => error => error.code === code;
export const alarm = { from:'pump',to:'staff',service:'alarm' };
export const guest = { from:'visitor',to:'pump',service:'monitor' };
export const staff = { from:'staff',to:'pump',service:'monitor' };
export const packet = {
  guest:{source:'192.0.2.155',destination:'192.0.2.15',protocol:'tcp',port:8443},
  staff:{source:'198.51.100.8',destination:'192.0.2.15',protocol:'tcp',port:8443},
  alarm:{source:'192.0.2.15',destination:'198.51.100.8',protocol:'udp',port:3001}
};

export function sampleInventory(keys) {
  return {
    zones:[
      { id:'staff',cidr:'198.51.100.0/24' },
      { id:'pump',cidr:'192.0.2.0/25' },
      { id:'visitor',cidr:'192.0.2.128/25' }
    ],
    services:[{id:'monitor',protocol:'tcp',port:8443},{id:'alarm',protocol:'udp',port:3001}],
    gateways:[{id:'field',key:keys.field.publicKey},{id:'office',key:keys.office.publicKey}],
    paths:[
      { ...{from:'pump',to:'staff'},via:['field','office'] },
      { ...{from:'visitor',to:'pump'},via:['office','field'] },
      { ...{from:'staff',to:'pump'},via:['office','field'] }
    ],
    essential:[alarm]
  };
}

export function setup(t, { durable = false }={}) {
  const keys = { desk:identity(), field:identity(), office:identity(), foreign:identity() };
  const root = durable ? mkdtempSync(join(tmpdir(),'fieldnet-test-')) : null;
  const path = id => root ? join(root,id+'.sqlite') : ':memory:';
  const handles = new Set();
  const keep = db => { handles.add(db);return db; };
  const close = db => { handles.delete(db);db.close(); };
  const control = keep(controller(path('desk')));
  const seed = {
    authority:keys.desk.publicKey,inventory:sampleInventory(keys),initial:{allow:[guest,alarm]}
  };
  initializeController(control,seed,time());
  const gateways = {};
  const profiles = {};
  const trusts = {};
  for (const id of ['field','office']) {
    gateways[id] = keep(device(path(id)));
    profiles[id] = provisioning(control,id,keys.desk.privateKey);
    trusts[id] = {authority:keys.desk.publicKey,gateway:id,device:keys[id].publicKey};
    configure(gateways[id],profiles[id],trusts[id],time());
  }
  t.after(() => {
    for (const handle of handles) handle.close();
    if (root) rmSync(root,{recursive:true,force:true});
  });
  return { control, gateways, keys, seed, profiles, trusts, keep, close, path, root };
}

export function start(ctx, id='change-a', tick=1) {
  const draftResult = draft(ctx.control,{id,target:{allow:[alarm,staff]}},time(tick));
  startRelease(ctx.control,id,draftResult.review.reviewHash,ctx.keys.desk.privateKey,time(tick+1));
  return id;
}

export function applyOn(ctx, id, phase, gateway, tick) {
  const command = issuedCommand(ctx.control,id,phase,gateway);
  return apply(ctx.gateways[gateway],command,ctx.keys[gateway].privateKey,time(tick));
}

export function ackOn(ctx, id, phase, gateway, tick) {
  const { receipt } = applyOn(ctx,id,phase,gateway,tick);
  return acceptReceipt(ctx.control,receipt,time(tick));
}
