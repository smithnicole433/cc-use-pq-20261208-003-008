import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { insist, readFile } from './contract.js';
import { identity } from './trust.js';
import { controller } from './release/store.js';
import { initializeController, provisioning } from './release/boot.js';
import { draft, preview, readReview, reviewQueue, withdrawDraft } from './release/review.js';
import { startRelease, chooseFinal, issuedCommand, acceptReceipt } from './release/rollout.js';
import { pendingCommands, commandEvidence } from './release/dispatch-list.js';
import { storedReceipt, localActivity } from './gateway/history.js';
import { explainAt } from './topology/explain.js';
import { collect } from './release/batch.js';
import { audit } from './release/audit.js';
import { releaseStatus, flowStatus, planContinuity, readEvents } from './release/readiness.js';
import { requestInspection, importInspection, inspectionStatus } from './release/inspection.js';
import { apply, configure, device, localProof, testLocal } from './gateway/local.js';

function createKeys(path) {
  const pair = identity();
  mkdirSync(path, { mode: 0o700 });
  const privateFile = join(path,'private.json');
  const publicFile = join(path,'public.json');
  writeFileSync(privateFile, JSON.stringify({ privateKey: pair.privateKey }), { mode:0o600, flag:'wx' });
  writeFileSync(publicFile, JSON.stringify({ publicKey: pair.publicKey }), { mode:0o644, flag:'wx' });
  return { privateFile, publicFile };
}

const entries = {
  'keygen': [null,['path'],[],a => createKeys(a.path)],
  'init': [controller,['input'],['now'],(a,db) => initializeController(db,a.input,a.now)],
  'profile': [controller,['gateway','key'],[],(a,db) => provisioning(db,a.gateway,a.key)],
  'preview': [controller,['input'],[],(a,db) => preview(db,a.input)],
  'draft': [controller,['input'],['now'],(a,db) => draft(db,a.input,a.now)],
  'review-queue': [controller,[],['after-id','limit'],(a,db) => reviewQueue(db,{after:a['after-id'],limit:a.limit})],
  'withdraw': [controller,['id','hash'],['now'],(a,db) => withdrawDraft(db,a.id,a.hash,a.now)],
  'review': [controller,['id'],[],(a,db) => readReview(db,a.id)],
  'continuity': [controller,['id'],[],(a,db) => planContinuity(db,a.id)],
  'start': [controller,['id','hash','key'],['now'],(a,db) => startRelease(db,a.id,a.hash,a.key,a.now)],
  'decide': [controller,['id','phase','key'],['now'],(a,db) => chooseFinal(db,a.id,a.phase,a.key,a.now)],
  'command': [controller,['id','phase','gateway'],[],(a,db) => issuedCommand(db,a.id,a.phase,a.gateway)],
  'receipt': [controller,['input'],['now'],(a,db) => acceptReceipt(db,a.input,a.now)],
  'collect': [controller,['input'],['now'],(a,db) => collect(db,a.input,a.now)],
  'pending': [controller,[],['gateway','after','limit'],(a,db) => pendingCommands(db,a)],
  'evidence': [controller,['id','gateway','phase'],[],(a,db) => commandEvidence(db,a.id,a.gateway,a.phase)],
  'explain': [controller,['input'],['id'],(a,db) => explainAt(db,a.input,a.id)],
  'status': [controller,['id'],[],(a,db) => releaseStatus(db,a.id)],
  'flow': [controller,['input'],[],(a,db) => flowStatus(db,a.input)],
  'events': [controller,[],['id','limit','after'],(a,db) => readEvents(db,a)],
  'audit': [controller,[],[],(_,db) => audit(db)],
  'ask': [controller,['gateway'],['now','ttl'],(a,db) => requestInspection(db,a.gateway,a.now,a.ttl)],
  'inspect': [controller,['input'],['now'],(a,db) => importInspection(db,a.input,a.now)],
  'inspection': [controller,['hash'],['now'],(a,db) => inspectionStatus(db,a.hash,a.now)],
  'gateway-init': [device,['input','trust'],['now'],(a,db) => configure(db,a.input,readFile(a.trust),a.now)],
  'gateway-apply': [device,['input','key'],['now'],(a,db) => apply(db,a.input,a.key,a.now)],
  'gateway-test': [device,['input'],[],(a,db) => testLocal(db,a.input)],
  'gateway-history': [device,[],['after','limit'],(a,db) => localActivity(db,a)],
  'gateway-receipt': [device,['input'],[],(a,db) => storedReceipt(db,a.input)],
  'gateway-proof': [device,['hash','key'],['now'],(a,db) => localProof(db,a.hash,a.key,a.now)]
};

function params([db, compulsory, optional]) {
  return { must: db ? ['db', ...compulsory] : compulsory, optional };
}

function help() {
  process.stdout.write('田网变更台\n');
  for (const [title, spec] of Object.entries(entries)) {
    const { must, optional } = params(spec);
    process.stdout.write(title + ' ' + [...must.map(key => '--' + key + ' <值>'),
      ...optional.map(key => '[--' + key + ' <值>]')].join(' ') + '\n');
  }
}

function run(arguments_) {
  const [action, ...args] = arguments_;
  if (action === undefined || action === '--help') return help();
  insist(Object.hasOwn(entries, action), 'usage', '没有此命令');
  const [open, , , perform] = entries[action];
  const { must, optional } = params(entries[action]);
  const options = Object.fromEntries([...must, ...optional].map(key => [key, { type:'string', multiple:true }]));
  const { values } = parseArgs({ options, args });
  for (const key of must) insist(values[key]?.[0], 'usage', '缺少 --' + key);
  const input = Object.create(null);
  for (const [key, items] of Object.entries(values)) {
    insist(items.length === 1, 'usage', '重复参数 --' + key);
    const [item] = items;
    if (['now','ttl','after','limit'].includes(key)) {
      insist(/^\d+$/u.test(item), 'usage', '需要十进制参数 --' + key);
      input[key] = Number(item);
    } else if (key === 'input') input[key] = readFile(item);
    else if (key === 'key') input[key] = readFile(item,4096).privateKey;
    else input[key] = item;
  }
  if (optional.includes('now')) input.now ??= Date.now();
  const db = open?.(input.db);
  try {
    const output = perform(input, db);
    process.stdout.write(JSON.stringify(output) + '\n');
    if (action === 'audit' && !output.ok) process.exitCode = 2;
  } finally {
    db?.close();
  }
}

try {
  run(process.argv.slice(2));
} catch (error) {
  process.stderr.write(JSON.stringify({ error: error.code ?? 'operation_failure', message: error.message }) + '\n');
  process.exitCode = 1;
}
