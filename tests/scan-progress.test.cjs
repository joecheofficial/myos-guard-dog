const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const inventory = { complete: true, issues: [], packages: Array.from({length: 5}, (_, i) => ({ name: `pkg-${i}`, version: '1.0.0', ecosystem: 'npm' })) };
const good = name => ({ packageName: name, version: '1.0.0', decision: {action: 'SILENT', coverage: 'complete', threat: 'SAFE'}, cveResults: {status: 'complete'} });

async function fixture(fn) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-dog-progress-'));
  try { await fn(root, await import('../src/scan-progress.js')); }
  finally { fs.rmSync(root, { recursive: true, force: true }); }
}

test('budgeted scan checkpoints each dependency and resumes without certifying old results', () => fixture(async (root, {scanWithProgress, readScanProgress}) => {
  let now = 0; const seen = [];
  const options = {manifest: path.join(root, 'package.json'), stateDir: root, budgetMs: 2, now: () => now, analyze: async pkg => { seen.push(pkg.name); now++; return good(pkg.name); }};
  const first = await scanWithProgress(inventory, {...options, runId: 'first'});
  assert.equal(first.status, 'incomplete');
  assert.equal(first.scannedDependencyCount, 2);
  assert.equal(first.deferredDependencyCount, 3);
  assert.equal(first.budgetExhausted, true);
  assert.equal(readScanProgress(options.manifest, root, 'old'), null);
  assert.equal(readScanProgress(options.manifest, root, 'first').scannedDependencyCount, 2);
  const second = await scanWithProgress(inventory, {...options, runId: 'second'});
  assert.deepEqual(seen, ['pkg-0', 'pkg-1', 'pkg-2', 'pkg-3']);
  assert.equal(second.scannedDependencyCount, 2, 'previous results must never count as current verification');
  assert.equal(second.coverage, 'incomplete');
}));

test('inventory change resets cursor; complete pass must recheck every package', () => fixture(async (root, {scanWithProgress}) => {
  let now = 0;
  const options = {manifest: path.join(root, 'package.json'), stateDir: root, budgetMs: 1, now: () => now, analyze: async pkg => {now++; return good(pkg.name);}};
  await scanWithProgress(inventory, options);
  const changed = structuredClone(inventory); changed.packages[0].version = '2.0.0';
  const seen = [];
  const result = await scanWithProgress(changed, {...options, budgetMs: 100, analyze: async pkg => {seen.push(pkg.name); return good(pkg.name);}});
  assert.deepEqual(seen, changed.packages.map(p => p.name));
  assert.equal(result.status, 'complete');
  assert.equal(result.deferredDependencyCount, 0);
}));

test('hard interruption preserves earlier findings and retries the unfinished dependency', () => fixture(async (root, {scanWithProgress, readScanProgress}) => {
  const {fork} = require('node:child_process');
  const {pathToFileURL} = require('node:url');
  const options = {manifest: path.join(root, 'package.json'), stateDir: root, budgetMs: 100, now: () => 0, runId: 'interrupted'};
  const childFile = path.join(root, 'interrupted.mjs');
  fs.writeFileSync(childFile, `
    import {scanWithProgress} from ${JSON.stringify(pathToFileURL(path.resolve(__dirname, '../src/scan-progress.js')).href)};
    await scanWithProgress(${JSON.stringify(inventory)}, {
      ...${JSON.stringify(options)}, now: () => 0,
      analyze: async pkg => {
        if (pkg.name === 'pkg-1') {
          // The previous dependency's checkpoint is durable before this call.
          process.channel.ref();
          process.send('checkpoint-ready');
          await new Promise(() => {});
        }
        return {...(${good.toString()})(pkg.name), decision: {action: 'BARK', coverage: 'complete'}};
      }
    });
  `);
  const child = fork(childFile, [], {execArgv: [], stdio: ['ignore', 'ignore', 'pipe', 'ipc']});
  let stderr = '';
  child.stderr.on('data', chunk => {stderr += chunk;});
  const exited = new Promise(resolve => child.once('close', (code, signal) => resolve({code, signal})));
  try {
    await new Promise((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(deadline);
        child.off('message', onMessage);
        child.off('error', onError);
        child.off('exit', onExit);
      };
      const onMessage = message => {
        if (message === 'checkpoint-ready') {cleanup(); resolve();}
      };
      const onError = error => {cleanup(); reject(error);};
      const onExit = (code, signal) => onError(new Error(`Child exited before checkpoint: ${code}/${signal}: ${stderr}`));
      const deadline = setTimeout(() => onError(new Error(`No checkpoint signal within 30 seconds: ${stderr}`)), 30000);
      child.on('message', onMessage);
      child.once('error', onError);
      child.once('exit', onExit);
    });
    const checkpoint = readScanProgress(options.manifest, root, 'interrupted');
    assert.equal(checkpoint.dangerousCount, 1);
    assert.equal(checkpoint.scannedDependencyCount, 1);
    assert.equal(child.kill('SIGKILL'), true);
    assert.equal((await exited).signal, 'SIGKILL');
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await exited;
  }
  const saved = readScanProgress(options.manifest, root, 'interrupted');
  assert.equal(saved.dangerousCount, 1);
  assert.equal(saved.scannedDependencyCount, 1);
  const seen = [];
  await scanWithProgress(inventory, {...options, analyze: async pkg => {seen.push(pkg.name); return good(pkg.name);}});
  assert.equal(seen[0], 'pkg-1');
}));

test('quota exhaustion stops remaining network work and keeps coverage incomplete', () => fixture(async (root, {scanWithProgress}) => {
  let calls = 0;
  const result = await scanWithProgress(inventory, {manifest: path.join(root, 'package.json'), stateDir: root, budgetMs: 100, analyze: async pkg => {calls++; return {...good(pkg.name), decision: {coverage: 'incomplete'}, scanResults: {status: 'rate_limited', error: 'quota exhausted'}};}});
  assert.equal(calls, 1);
  assert.equal(result.quotaExhausted, true);
  assert.equal(result.status, 'incomplete');
}));


test('real CLI child returns before its budget and continues at the next dependency', () => fixture(async (root) => {
  const {spawnSync} = require('node:child_process');
  const {pathToFileURL} = require('node:url');
  const manifest = path.join(root, 'package.json');
  fs.writeFileSync(manifest, '{}');
  fs.writeFileSync(path.join(root, 'package-lock.json'), JSON.stringify({lockfileVersion: 3, packages: Object.fromEntries(inventory.packages.map(p => [`node_modules/${p.name}`, {version: p.version, resolved: `https://registry.npmjs.org/${p.name}/-/${p.name}-1.0.0.tgz`}]))}));
  const preload = path.join(root, 'preload.mjs');
  const source = pathToFileURL(path.resolve(__dirname, '../src/index.js')).href;
  fs.writeFileSync(preload, `import {GuardDog} from ${JSON.stringify(source)};
    let clock = Date.now(); Date.now = () => clock;
    GuardDog.prototype.cveFixture=true;
    const {CVEChecker}=await import(${JSON.stringify(pathToFileURL(path.resolve(__dirname,'../src/cve-checker.js')).href)});
    CVEChecker.prototype.checkCVEs=async function(n,e,v){return {status:'complete',version:v,vulnerabilities:[],severity:{critical:0,high:0,medium:0,low:0}};};
    GuardDog.prototype.analyze = async function(name) {
      clock += 60;
      return {packageName: name, version: '1.0.0', decision: {action: 'SILENT', coverage: 'complete', threat: 'SAFE'}, cveResults: {status: 'complete'}};
    };`);
  const args = ['--import', pathToFileURL(preload).href, path.resolve(__dirname, '../bin/scan-deps.js'), manifest, '--json', '--budget-ms', '100'];
  const env = {...process.env, GUARDOG_HOME: path.join(root, 'state')};
  const first = spawnSync(process.execPath, args, {env, encoding: 'utf8', timeout: 60000});
  assert.equal(first.status, 2, first.stderr);
  const one = JSON.parse(first.stdout);
  assert.equal(one.scannedDependencyCount, 2);
  assert.equal(one.resume.nextIndex, 2);
  assert.equal(one.budgetExhausted, true);
  const second = spawnSync(process.execPath, args, {env, encoding: 'utf8', timeout: 60000});
  assert.equal(second.status, 2, second.stderr);
  assert.equal(JSON.parse(second.stdout).resume.nextIndex, 4);
}));


test('real killed child leaves a recoverable current snapshot', () => fixture(async root => {
  const {spawnSync} = require('node:child_process');
  const {pathToFileURL} = require('node:url');
  const {runNightly} = await import('../bin/nightly-scan.js');
  const manifest = path.join(root, 'package.json');
  fs.writeFileSync(manifest, '{}');
  fs.writeFileSync(path.join(root, 'package-lock.json'), JSON.stringify({lockfileVersion: 3, packages: Object.fromEntries(inventory.packages.map(p => [`node_modules/${p.name}`, {version: p.version, resolved: `https://registry.npmjs.org/${p.name}/-/${p.name}-1.0.0.tgz`}]))}));
  const preload = path.join(root, 'preload.mjs');
  fs.writeFileSync(preload, `import {GuardDog} from ${JSON.stringify(pathToFileURL(path.resolve(__dirname, '../src/index.js')).href)};
    GuardDog.prototype.cveFixture=true;
    const {CVEChecker}=await import(${JSON.stringify(pathToFileURL(path.resolve(__dirname,'../src/cve-checker.js')).href)});
    CVEChecker.prototype.checkCVEs=async function(n,e,v){return {status:'complete',version:v,vulnerabilities:[],severity:{critical:0,high:0,medium:0,low:0}};};
    GuardDog.prototype.analyze = async function(name) {
      if (name === 'pkg-1') await new Promise(resolve => setTimeout(resolve, 10000));
      return {packageName: name, version: '1.0.0', decision: {action: 'BARK', coverage: 'complete'}, cveResults: {status: 'complete'}};
    };`);
  const previous = process.env.GUARDOG_HOME;
  process.env.GUARDOG_HOME = path.join(root, 'state');
  fs.mkdirSync(process.env.GUARDOG_HOME);
  fs.writeFileSync(path.join(process.env.GUARDOG_HOME, 'config.json'), JSON.stringify({nightlyUpdates: false}));
  try {
    const receipt = runNightly({advisoryFirst:false,roots: [root], manifestTimeoutMs: 2000, healthOptions: {platform: 'linux', run: () => ({status: 0, stdout: ''})}, run: (command, args, options) => spawnSync(command, ['--import', pathToFileURL(preload).href, ...args], options)});
    assert.equal(receipt.timeouts, 1);
    assert.equal(receipt.scannedDependencyCount, 4);
    assert.equal(receipt.dangerousCount, 4);
    assert.equal(receipt.status, 'dangerous');
    assert.equal(receipt.exitCode, 1);
  } finally {if(previous === undefined) delete process.env.GUARDOG_HOME; else process.env.GUARDOG_HOME = previous;}
}));


test('checkpoint write failure retains detected danger in the returned summary', () => fixture(async (root, {scanWithProgress}) => {
  const summary = await scanWithProgress(inventory, {manifest: path.join(root, 'package.json'), stateDir: root, budgetMs: 100, analyze: async pkg => {
    const directory = path.join(root, 'scan-progress');
    const file = path.join(directory, fs.readdirSync(directory).find(name => name.endsWith('.json')));
    fs.unlinkSync(file); fs.mkdirSync(file); // Force atomic rename to fail after a finding.
    return {...good(pkg.name), decision: {action: 'BARK', coverage: 'complete'}};
  }});
  assert.equal(summary.status, 'dangerous');
  assert.equal(summary.coverage, 'incomplete');
  assert.equal(summary.dangerousCount, 1);
  assert.match(summary.progressError, /checkpoint/i);
  assert.equal(summary.scannedDependencyCount, 1);
}));

test('bounded workers checkpoint out-of-order completion without skipping unfinished work', () => fixture(async (root, {scanWithProgress,readScanProgress}) => {
 let active=0,peak=0;
 const result=await scanWithProgress(inventory,{manifest:path.join(root,'package.json'),stateDir:root,budgetMs:1000,concurrency:3,runId:'pool',analyze:async pkg=>{
  active++;peak=Math.max(peak,active); await new Promise(r=>setTimeout(r,pkg.name==='pkg-0'?30:2));active--;return good(pkg.name);
 }});
 assert.equal(peak,3); assert.equal(result.scannedDependencyCount,5); assert.equal(result.status,'complete');
 assert.equal(readScanProgress(path.join(root,'package.json'),root,'pool').resume.nextIndex,0);
}));

test('a concurrent manual scan cannot overwrite the current manifest cursor',()=>fixture(async(root,{scanWithProgress})=>{
 let unlock;const gate=new Promise(r=>unlock=r);
 const options={manifest:path.join(root,'package.json'),stateDir:root,budgetMs:1000,analyze:async p=>{await gate;return good(p.name);}};
 const first=scanWithProgress(inventory,options);
 await assert.rejects(scanWithProgress(inventory,options),/lease/);
 unlock();assert.equal((await first).status,'complete');
}));

test('changed inventory cannot inherit advisory-complete coverage from a prior snapshot',()=>fixture(async(root,{scanWithProgress,readScanProgress})=>{
 const manifest=path.join(root,'package.json'),one={complete:true,issues:[],packages:[{name:'a',version:'1.0.0'}]},two={...one,packages:[{name:'b',version:'1.0.0'}]};
 const prior=await scanWithProgress(one,{manifest,stateDir:root,budgetMs:1000,runId:'same-run',analyze:async p=>good(p.name)});
 assert.equal(readScanProgress(manifest,root,'same-run',two),null);
 const {mergeAuditPhases}=await import('../src/scan-summary.js');
 const current=await scanWithProgress(two,{manifest,stateDir:root,budgetMs:1,now:()=>10,analyze:async p=>({...good(p.name),cveResults:{status:'unavailable'},decision:{action:'SILENT',coverage:'incomplete'}})});
 const merged=mergeAuditPhases(prior,current);assert.equal(merged.advisoryCheckedCount,0);assert.ok(merged.issues.some(i=>/inventory changed/.test(i)));
}));

test('a rotating pass ends at its boundary and never certifies earlier nights', () => fixture(async (root, {scanWithProgress}) => {
  let tick=0;
  const seen=[];
  const run=budgetMs=>scanWithProgress(inventory,{manifest:path.join(root,'package.json'),stateDir:root,budgetMs,now:()=>tick,
    analyze:async p=>{seen.push(p.name);tick++;return good(p.name);}});
  await run(2); await run(2);
  const last=await run(2);
  assert.deepEqual(seen,inventory.packages.map(p=>p.name));
  assert.equal(last.resume.passFinished,true);
  assert.equal(last.resume.nextIndex,0);
  assert.equal(last.scannedDependencyCount,1);
  assert.equal(last.coverage,'incomplete');
  assert.equal((await run(10)).coverage,'complete');
}));

test('wrap retains the worker pool when a full recheck fits', () => fixture(async (root,{scanWithProgress})=>{
  const data={...inventory,packages:Array.from({length:8},(_,i)=>({name:String(i)}))};
  let now=0,active=0,peak=0;
  const options={manifest:path.join(root,'package.json'),stateDir:root,now:()=>now};
  await scanWithProgress(data,{...options,budgetMs:4,analyze:async p=>{now++;return good(p.name);}});
  const result=await scanWithProgress(data,{...options,budgetMs:100,concurrency:4,analyze:async p=>{
    if(Number(p.name)<4) peak=Math.max(peak,++active);
    await new Promise(resolve=>setImmediate(resolve));
    if(Number(p.name)<4) active--;
    return good(p.name);
  }});
  assert.equal(peak,4);
  assert.equal(result.coverage,'complete');
}));
