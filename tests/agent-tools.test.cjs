const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),{spawnSync}=require('node:child_process');
const load=()=>import('../src/agent-tools.js');
function tempHome(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'gd tools '));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return dir;}
function write(file,text=''){fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,text);}
const REMOVED='| Extension Identifier | Removal Date | Type |\n|---|---|---|\n'+Array.from({length:60},(_,i)=>`| pub${i}.bad-ext | 12/0${i%9+1}/2099 | Malware |`).join('\n')+'\n| nice.spammy | 12/01/2026 | Spam |\n| Evil.Theme | 11/30/2099 |  Malware  |\n| Back.Again | 1/5/2020 | Impersonation, Malware |\n';
// Fake network: advisories keyed by "name@version", registry versions keyed by name.
function net({vulns={},latest={},fail=[],removed=REMOVED}={}){
 const calls=[];
 const fetchImpl=async(url,init={})=>{
  calls.push(url);
  if(fail.some(f=>url.includes(f)))throw Error('network down');
  const json=body=>({ok:true,status:200,json:async()=>body,text:async()=>String(body)});
  if(url.includes('api.osv.dev')){const q=JSON.parse(init.body);return json({vulns:vulns[q.package.name+'@'+q.version]||[]});}
  if(url.includes('registry.npmjs.org')){const name=decodeURIComponent(url.split('registry.npmjs.org/')[1].replace(/\/latest$/,''));return name in latest?json({version:latest[name]}):{ok:false,status:404};}
  if(url.includes('pypi.org')){const name=url.split('/pypi/')[1].split('/')[0];return name in latest?json({info:{version:latest[name]}}):{ok:false,status:404};}
  if(url.includes('RemovedPackages.md'))return json(removed);
  throw Error('unexpected url '+url);
 };
 return {fetchImpl,calls};
}
const fix=(id,name,fixed)=>({id,affected:[{package:{name},ranges:[{events:[{introduced:'0'},{fixed}]}]}]});
const base=(home,extra)=>({home,platform:'linux',env:{},execPath:path.join(home,'none','bin','node'),systemRoots:[],...extra});
const rules=r=>r.findings.map(f=>f.ruleId+':'+f.severity).sort();

test('package specs and MCP launch commands are parsed, and non-registry sources are left alone',async()=>{
 const {parsePackageSpec:p,mcpLaunch:m}=await load(),c={notes:[]};
 assert.deepEqual(p('@scope/name@1.2.3','npm'),{ecosystem:'npm',name:'@scope/name',version:'1.2.3'});
 assert.deepEqual(p('name@latest','npm'),{ecosystem:'npm',name:'name',version:null});
 assert.deepEqual(p('zotero-mcp-server==0.18.1','PyPI'),{ecosystem:'PyPI',name:'zotero-mcp-server',version:'0.18.1'});
 assert.equal(p('mcp[cli]','PyPI').name,'mcp');
 for(const bad of ['./local','/abs/path','git+https://x/y','https://x/y','github:a/b','..\\x','a b',''])assert.equal(p(bad,'npm'),null,bad);
 assert.equal(m({command:'npx',args:['-y','mcp-remote@0.1.10','https://x']},c).name,'mcp-remote');
 assert.equal(m({command:'cmd',args:['/c','npx','-y','@a/b']},c).name,'@a/b');
 assert.equal(m({command:'C:\\Program Files\\nodejs\\npx.cmd',args:['--package','@a/b@2.0.0','run-it']},c).version,'2.0.0');
 assert.equal(m({command:'uvx',args:['--from','zotero-mcp-server==0.18.1','zotero-mcp']},c).name,'zotero-mcp-server');
 assert.equal(m({command:'uv',args:['tool','run','mcp-server-git']},c).ecosystem,'PyPI');
 assert.equal(m({command:'pnpm',args:['dlx','some-mcp']},c).name,'some-mcp');
 for(const none of [{type:'http',url:'https://x'},{command:'node',args:['server.js']},{command:'docker',args:['run','x']},null,{command:5}])assert.equal(m(none,c),null);
 // Anything that starts a package we cannot name safely is reported, never guessed.
 for(const odd of [{command:'npx',args:['-y']},{command:'uvx',args:['--with','requests','mcp-server-git']},{command:'uvx',args:['-p','3.12','pkg']},{command:'npx',args:['--cache','mycache','pkg']},{command:'npx',args:['--registry','https://npm.corp/','@corp/mcp']},{command:'npx',args:['--registry=https://npm.corp/','@corp/mcp']},{command:'npm',args:['exec','localbin']},{command:'npx',args:['pkg@1.x']},{command:'npx',args:['pkg@next']},{command:'uvx',args:['pkg>=1.0']},{command:'npx',args:['./local-server']}])assert.equal(typeof m(odd,c).unresolved,'string',JSON.stringify(odd));
 assert.equal(m({command:'cmd',args:['/d','/c','npx','-y','@a/b']},c).name,'@a/b');
 assert.equal(m({command:'npx',args:['--','pkg@1.2.3']},c).version,'1.2.3');
 assert.equal(m({command:'pnpm',args:['exec','localbin']},c),null);
});

test('clean computer: everything current gives clear and exit 0',async t=>{
 const {checkAgentTools}=await load(),home=tempHome(t);
 write(path.join(home,'.local/share/claude/versions/2.1.353'),'');
 write(path.join(home,'.cursor/mcp.json'),JSON.stringify({mcpServers:{docs:{command:'npx',args:['-y','good-mcp']},web:{type:'http',url:'https://x'}}}));
 fs.mkdirSync(path.join(home,'.vscode/extensions/editorconfig.editorconfig-0.18.2'),{recursive:true});
 const n=net({latest:{'good-mcp':'1.0.0'}}),r=await checkAgentTools(base(home,{fetchImpl:n.fetchImpl}));
 assert.equal(r.status,'clear');assert.equal(r.exitCode,0);assert.equal(r.coverage.tools,1);assert.equal(r.coverage.mcpPackages,1);assert.equal(r.coverage.mcpServers,2);assert.equal(r.coverage.extensions,1);
});

test('an outdated agent tool is an update notice, never an alarm; advisories with no fix are not reported',async t=>{
 const {checkAgentTools,renderAgentToolsText}=await load(),home=tempHome(t);
 write(path.join(home,'.local/share/claude/versions/2.1.100'),'');write(path.join(home,'.local/share/claude/versions/2.1.90'),'');
 write(path.join(home,'.npm-global/lib/node_modules/mcp-remote/package.json'),JSON.stringify({name:'mcp-remote',version:'0.1.20'}));
 const n=net({vulns:{'@anthropic-ai/claude-code@2.1.100':[fix('CVE-1','@anthropic-ai/claude-code','2.1.163'),fix('CVE-2','@anthropic-ai/claude-code','2.1.251')],'mcp-remote@0.1.20':[{id:'CVE-3',affected:[{package:{name:'mcp-remote'},ranges:[{events:[{introduced:'0'}]}]}]}]}});
 const r=await checkAgentTools(base(home,{fetchImpl:n.fetchImpl}));
 assert.deepEqual(rules(r),['GD-TOOL-UPDATE:medium']);assert.equal(r.status,'review');assert.equal(r.exitCode,0);
 assert.match(r.findings[0].message,/2\.1\.100 is missing 2 published security fix\(es\)\. Version 2\.1\.251/);
 assert.match(renderAgentToolsText(r),/\[UPDATE\]/);assert.doesNotMatch(renderAgentToolsText(r),/\u2014/);
});

test('MCP servers: a malicious pinned release is high, an unpinned launch is judged by what runs today',async t=>{
 const {checkAgentTools}=await load(),home=tempHome(t),root=tempHome(t);
 write(path.join(home,'.claude.json'),JSON.stringify({mcpServers:{z:{command:'uvx',args:['zotero-mcp-server==0.18.1']}},projects:{'/p':{mcpServers:{r:{command:'npx',args:['-y','mcp-remote@0.1.10']}}}}}));
 write(path.join(root,'app/.mcp.json'),JSON.stringify({mcpServers:{hijack:{command:'npx',args:['-y','was-fine']},typo:{command:'npx',args:['-y','no-such-pkg']}}}));
 write(path.join(root,'.vscode/mcp.json'),JSON.stringify({servers:{ok:{command:'npx',args:['good-mcp']}}}));
 const n=net({latest:{'was-fine':'3.0.1','good-mcp':'1.0.0'},vulns:{'zotero-mcp-server@0.18.1':[{id:'MAL-2026-21771'}],'mcp-remote@0.1.10':[fix('CVE-2025-6514','mcp-remote','0.1.16')],'was-fine@3.0.1':[{id:'MAL-2026-1'}]}});
 const r=await checkAgentTools(base(home,{roots:[root],fetchImpl:n.fetchImpl}));
 assert.deepEqual(rules(r),['GD-MCP-MALICIOUS-PACKAGE:high','GD-MCP-MALICIOUS-PACKAGE:high','GD-MCP-PACKAGE-MISSING:medium','GD-MCP-UPDATE:medium']);
 assert.equal(r.exitCode,1);assert.match(r.findings.find(f=>/was-fine/.test(f.message)).message,/today that means version 3\.0\.1/);
});

test('an MCP server run from an installed package is checked at its installed version',async t=>{
 const {checkAgentTools}=await load(),home=tempHome(t),pkg=path.join(home,'lib/node_modules/@up/ctx');
 write(path.join(pkg,'package.json'),JSON.stringify({name:'@up/ctx',version:'1.0.0'}));
 write(path.join(home,'.cursor/mcp.json'),JSON.stringify({mcpServers:{c:{command:'node',args:[path.join(pkg,'dist/index.js')]}}}));
 const n=net({vulns:{'@up/ctx@1.0.0':[fix('CVE-9','@up/ctx','1.2.0')]}}),r=await checkAgentTools(base(home,{fetchImpl:n.fetchImpl}));
 assert.deepEqual(rules(r),['GD-MCP-UPDATE:medium']);assert.equal(n.calls.some(u=>u.includes('registry.npmjs.org')),false);
});

test('extensions: malware removals are high in VS Code and a name match elsewhere is a prompt; spam is ignored',async t=>{
 const {checkAgentTools,parseRemovedExtensions}=await load(),home=tempHome(t);
 for(const d of ['.vscode/extensions/evil.theme-1.0.0','.vscode/extensions/nice.spammy-2.0.0','.vscode/extensions/good.one-1.2.3-darwin-arm64','.cursor/extensions/pub3.bad-ext-0.0.1'])fs.mkdirSync(path.join(home,d),{recursive:true});
 assert.equal(parseRemovedExtensions(REMOVED).size,62);
 fs.mkdirSync(path.join(home,'.vscode/extensions/back.again-3.0.0'),{recursive:true});fs.mkdirSync(path.join(home,'.vscode/extensions/pub5.bad-ext-1.0.0'),{recursive:true});
 write(path.join(home,'.vscode/extensions/.obsolete'),JSON.stringify({'pub5.bad-ext-1.0.0':true}));
 const r=await checkAgentTools(base(home,{fetchImpl:net().fetchImpl}));
 // back.again was installed after its removal date, pub5 is already uninstalled.
 assert.deepEqual(rules(r),['GD-EXTENSION-MALWARE:high','GD-EXTENSION-REMOVED-NAME:medium','GD-EXTENSION-REMOVED-NAME:medium']);assert.equal(r.coverage.extensions,5);
});

test('failed lookups are incomplete, never clear; a short removal list is not trusted',async t=>{
 const {checkAgentTools}=await load(),home=tempHome(t);
 write(path.join(home,'.local/share/claude/versions/2.1.100'),'');
 write(path.join(home,'.cursor/mcp.json'),JSON.stringify({mcpServers:{a:{command:'npx',args:['x-mcp']}}}));
 fs.mkdirSync(path.join(home,'.vscode/extensions/a.b-1.0.0'),{recursive:true});
 let r=await checkAgentTools(base(home,{fetchImpl:net({fail:['osv.dev','npmjs.org','RemovedPackages']}).fetchImpl}));
 assert.equal(r.status,'incomplete');assert.equal(r.exitCode,2);assert.equal(r.issues.length,3);
 r=await checkAgentTools(base(home,{fetchImpl:net({latest:{'x-mcp':'1.0.0'},removed:'| a.b | 12/01/2026 | Malware |'}).fetchImpl}));
 assert.equal(r.status,'incomplete');assert.match(r.issues[0],/looks incomplete/);
 r=await checkAgentTools(base(home,{maxLookups:1,fetchImpl:net({latest:{'x-mcp':'1.0.0'}}).fetchImpl}));
 assert.equal(r.status,'incomplete');
});

test('odd settings files do not crash; one that cannot be understood is incomplete, never clear',async t=>{
 const {checkAgentTools,stripJsonComments}=await load(),home=tempHome(t);
 write(path.join(home,'.cursor/mcp.json'),JSON.stringify({mcpServers:{a:null,b:'x',c:{command:['npx']},d:{command:'npx',args:'nope'}},projects:null,servers:[1,2]}));
 let r=await checkAgentTools(base(home,{fetchImpl:net().fetchImpl}));
 assert.equal(r.status,'incomplete');assert.match(r.issues[0],/1 MCP server\(s\) start a package that could not be worked out/);
 fs.rmSync(path.join(home,'.cursor'),{recursive:true});write(path.join(home,'.claude.json'),'{broken');
 r=await checkAgentTools(base(home,{fetchImpl:net().fetchImpl}));
 assert.equal(r.status,'incomplete');assert.equal(r.exitCode,2);assert.match(r.issues[0],/could not be understood/);
 assert.equal(checkAgentTools.length>=0,true);
 assert.deepEqual(JSON.parse(stripJsonComments('{ // note\n "a": "http://x/*y*/", /* c */ "b": [1,2,], }')),{a:'http://x/*y*/',b:[1,2]});
});

test('settings with comments are read; ranges are not guessed; private packages stay private',async t=>{
 const {checkAgentTools}=await load(),home=tempHome(t),root=tempHome(t);
 write(path.join(root,'.vscode/mcp.json'),'{\n // our servers\n "servers": { "bad": { "command": "npx", "args": ["-y", "was-fine"] }, },\n}');
 write(path.join(home,'.npmrc'),'@corp:registry=https://npm.corp.example/\n');
 write(path.join(home,'.cursor/mcp.json'),JSON.stringify({mcpServers:{priv:{command:'npx',args:['-y','@corp/secret-mcp']},gone:{command:'npx',args:['-y','@other/not-public']}}}));
 const n=net({latest:{'was-fine':'3.0.1'},vulns:{'was-fine@3.0.1':[{id:'MAL-2026-1'}]}});
 const r=await checkAgentTools(base(home,{roots:[root],fetchImpl:n.fetchImpl}));
 assert.deepEqual(rules(r),['GD-MCP-MALICIOUS-PACKAGE:high']);
 assert.equal(n.calls.some(u=>/corp|secret/.test(u)),false,'a private-registry name must not leave the computer');
 assert.match(r.coverage.notes.join(' '),/private registry in your npm settings/);assert.match(r.coverage.notes.join(' '),/probably a private package/);
 const missing=await checkAgentTools(base(home,{roots:[path.join(root,'nope')],fetchImpl:n.fetchImpl}));
 assert.equal(missing.status,'incomplete');
});

test('the suggested fix is on the release line that is installed, and advisory pages are followed',async t=>{
 const {checkAgentTools}=await load(),home=tempHome(t);
 write(path.join(home,'.npm-global/lib/node_modules/mcp-remote/package.json'),JSON.stringify({name:'mcp-remote',version:'1.2.0'}));
 let page=0;
 const fetchImpl=async(url,init)=>({ok:true,status:200,json:async()=>{const q=JSON.parse(init.body);if(!q.page_token){page++;return {vulns:[{id:'CVE-A',affected:[{package:{name:'mcp-remote'},ranges:[{events:[{introduced:'1.0.0'},{fixed:'1.2.5'},{introduced:'2.0.0'},{fixed:'2.0.1'}]}]}]}],next_page_token:'t2'};}return {vulns:[{id:'CVE-B',affected:[{package:{name:'mcp-remote'},ranges:[{events:[{introduced:'0'},{fixed:'1.2.2'}]}]}]}]};}});
 const r=await checkAgentTools(base(home,{fetchImpl}));
 assert.match(r.findings[0].message,/missing 2 published security fix\(es\)\. Version 1\.2\.5 or later/);
});

test('CLI: an unknown option exits 2 with one JSON document',t=>{
 const home=tempHome(t),r=spawnSync(process.execPath,[path.resolve(__dirname,'../src/index.js'),'tools','--nope','--json'],{encoding:'utf8',env:{PATH:process.env.PATH,HOME:home,USERPROFILE:home,GUARDOG_HOME:path.join(home,'state')},cwd:home});
 assert.equal(r.status,2);assert.equal(JSON.parse(r.stdout).taskClass,'agent_tools');
});
