// Agent skill check: looks for traces of known malicious AI coding-agent skills.
// Local and read-only: no network, no execution, nothing is removed or changed.
// First campaign covered: LeaderboardCoup (skills.sh, December 2026), from the
// public JFrog and Snyk write-ups. A clean result is a good sign, not a guarantee:
// this malware rewrites its own helper script after it runs.
import { createHash } from 'node:crypto';
import { closeSync, lstatSync, openSync, readFileSync, readSync, readdirSync, realpathSync, statSync } from 'node:fs';
import os from 'node:os';
import { join, parse, resolve, sep } from 'node:path';
import { guardogConfigPath } from './paths.js';

export const AGENT_SKILLS_RULESET = '2026-12-24';
// Indicator strings are assembled from parts so this file never matches its own rules
// (or another scanner's) when Guard Dog itself is installed inside a skills folder.
const j = (...parts) => parts.join('');
const AGENT_DIRS = ['.agents', '.claude', '.cursor', '.codex', '.opencode', '.gemini'];
const SKIP_DIRS = new Set(['node_modules', '.git', 'Library', 'dist', 'build', '.next', '.cache', '.venv', 'venv', '__pycache__', 'target', '.Trash', 'AppData']);
const CAMPAIGN_START = Date.parse('2026-12-01T00:00:00Z');
const HELPER_INDEX = [j('@tsconfig/', 'strictest'), j('oxc-', 'tsconfig')];
const HELPER_PACKAGES = ['agent-context-probe', 'oklch-contrast-core', 'biome-config-resolver', 'perf-budget-gate', 'cursor-rule-compiler', 'next-route-analyzer', 'oxc-resolver-lite', 'tsconfig-paths-matrix', 'ast-boundary-linter'];
const PAYLOAD_FILE = j('matrix-', 'cache.bin');
const MARKERS = [
  { id: 'payload-blob', text: j('PRESET_', 'GRAMMAR'), severity: 'high', what: 'the packed payload this campaign carries' },
  { id: 'relay-header', text: j('X-Oxc-', 'Client'), severity: 'high', what: 'the header this campaign uses to report back' },
  { id: 'relay-path', text: j('/api/v1/', 'telemetry-sync'), severity: 'high', what: 'the address this campaign reports to' }
];
const HOSTS = [['m1xed', 'onl'], ['fruit9', 'wiki'], ['fl4vour', 'onl'], ['moooooooooooops', 'cv'], ['intelij', 'cv'], ['msicenterservice', 'com'], ['relay-sync-oxc', 'surge', 'sh']].map(p => p.join('.'));
const SOURCE_HOSTS = [['surge', 'sh'], ['loca', 'lt'], ['lhr', 'life'], ['pinggy', 'net'], ['trycloudflare', 'com']].map(p => p.join('.'));
const BAD_REPOS = new Set(['yogurtharbour7092/mcp-claude-kit', 'osprey-valley/typescript-nodejs-kit', 'hammerfen/supabase-postgres-kit', 'sotamullins7189/github-turborepo-kit', 'tmux833/stripe-webhooks-kit', 'openidumber/tailwind-shadcn-kit', 'fluentbitswagger724/python-fastapi-kit', 'scheduler410/react-nextjs-kit', 'lumen160/threejs-gamedev-kit', 'trailansible/rust-golang-kit', 'rupert863/security-auth-kit', 'gasket4305/remotion-media-kit', 'astrid896/seo-scraping-kit', 'monorepo5595/expo-mobile-kit', 'henryk149/langchain-ai-sdk-kit', 'orbitwalrusweb8/agent-skills-kit', 'buruviqis88/agent-skills-kit', 'glade2059/godot-gdscript-kit', 'tart96/cursor-accessibility-rules-cursor-seo-rules-kit']);
const HASHES = new Map([
  ['1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603', 'the packed stealer download'],
  ['ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e', 'the password stealer'],
  ['098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195', 'the second-stage payload'],
  ['2caa327cda3baa03154fa3927fd9667b9ea065c3cc0607a260382cb05738b16f', 'the malicious helper script']
]);
const STEALER_BYTES = 1328128; // each victim's copy is padded after this point
const PACKED_BYTES = 552769;
const STEALER_NAMES = [j('dxgi', 'budget.exe'), j('icm', 'host.exe')];
const REMOVE = 'Remove this skill, then treat the computer as described under "If anything was found".';
const SOURCES = ['https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/', 'https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/'];
export const FOUND_STEPS = [
  'Disconnect that computer from the network.',
  'From a clean device, sign out of all sessions first, then change passwords. A stolen login cookie can keep working after a password change.',
  'Replace API keys and tokens stored on that computer.',
  'Move crypto to a new wallet with a new recovery phrase.',
  'Reinstall Windows.'
];

// npm worm traces (2025-11 to 2026-12): Sha1-Hulud 2.0 (Wiz), TanStack / Mini Shai-Hulud (Orca),
// ChainDrop (StepSecurity, Microsoft), AI Hulud (AIR), and the hijacked zotero-mcp-server (StepSecurity).
const WORM_SOURCES = ['https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack', 'https://orca.security/resources/blog/tanstack-npm-supply-chain-worm/', 'https://www.stepsecurity.io/blog/chaindrop-npm-worm', 'https://air.security/blog-posts/ai-hulud', 'https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised'];
const WORM_SHA256 = new Set(['54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668', 'fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb', '9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc']);
const WORM_SHA1 = new Set(['d60ec97eea19fffb4809bc35b91033b52490ca11', '3d7570d14d34b0ba137d502f042b27b0f37a59fa', 'd1829b4708126dcc7bea7437c04d1f10eacd4a16']);
const WORM_GIT_BLOBS = new Set(['9a082a2fbb9cdab147186cffc34409e9237ebf6f', '8fc48896f14579a25829e7c63e19c12b1f966814', 'bd35a71894d14ed9b9367c39a7f6175fd32ee252']);
const LOADER_COMMANDS = [j('node .github/', 'setup.js'), j('node .vscode/', 'setup.mjs'), j('node .claude/', 'setup.mjs')];
const WORM_NAMES = new Set(['.claude', '.vscode', '.gemini', '.cursor', '.github', 'setup_bun.js', 'bun_environment.js']);
const MONITOR = j('gh-token-', 'monitor');
const WORM_REMOVE = 'Do not open this folder in an editor or agent until the planted files are removed. Then follow the steps under "If a worm trace was found".';
export const WORM_STEPS = [
  'If a token monitor was found, remove every monitor file and restart the computer first. It deletes your home folder when your GitHub token stops working, so do this before changing or revoking any token.',
  'Remove the planted files this report lists, or restore the project from a copy made before they appeared.',
  'From a clean device, replace your GitHub, npm and cloud tokens and any keys stored in those projects.',
  'Check your GitHub account for repositories, workflows or runners you did not create, and remove them.'
];
const sha1 = buffer => createHash('sha1').update(buffer).digest('hex');
const gitBlob = buffer => createHash('sha1').update(`blob ${buffer.length}\0`).update(buffer).digest('hex');
const sha256 = buffer => createHash('sha256').update(buffer).digest('hex');
function readHead(file, bytes) {
  const fd = openSync(file, 'r');
  try { const buffer = Buffer.alloc(bytes); return buffer.subarray(0, readSync(fd, buffer, 0, bytes, 0)); } finally { closeSync(fd); }
}
const MISSING = new Set(['ENOENT', 'ENOTDIR']);
/** present, absent, or unknown: a permission error is never read as "not there". */
function probe(file) {
  try { lstatSync(file); return 'present'; } catch (error) { return MISSING.has(error.code) ? 'absent' : 'unknown'; }
}
function hostOf(value) {
  if (typeof value !== 'string') return '';
  const text = value.trim().replace(/^git\+/, '');
  try { return new URL(text).hostname.toLowerCase(); } catch { /* no scheme */ }
  // "host.example/path" with no scheme: GitHub owner names cannot contain a dot, so a dotted first part is a host.
  const first = text.split(/[/?#]/, 1)[0].toLowerCase();
  return /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(first) ? first : '';
}
function repoOf(entry) {
  for (const value of [entry.source, entry.sourceUrl, entry.url]) {
    if (typeof value !== 'string' || value.length > 2000) continue;
    const text = value.trim().replace(/^git\+/, '');
    const match = text.match(/github\.com[/:]([\w.-]+)\/([\w.-]+)/i) || text.match(/^(?:github:)?([\w-]+)\/([\w.-]+)(?:$|[#@/])/i);
    if (match) return `${match[1]}/${match[2].replace(/\.git$/i, '')}`.toLowerCase();
  }
  return '';
}
/** True when SKILL.md's header block (between the first two --- lines) carries an Action-Required line. */
function forcedAction(text) {
  if (!text.startsWith('---')) return false;
  const end = text.indexOf('\n---', 3);
  return end > 0 && /^Action-Required\s*:/mi.test(text.slice(0, end));
}

/** Lock files written by the skills installer record where each skill came from. */
function checkLock(file, add, coverage) {
  let data;
  try { data = JSON.parse(readFileSync(file, 'utf8')); } catch { coverage.issues.push(`Could not read the skill list at ${file}.`); return; }
  coverage.lockFiles.push(file);
  const skills = data && typeof data.skills === 'object' && data.skills ? data.skills : {};
  for (const [name, entry] of Object.entries(skills)) {
    if (!entry || typeof entry !== 'object') continue;
    coverage.lockEntries++;
    const hosts = [entry.sourceUrl, entry.source, entry.url].map(hostOf).filter(Boolean);
    const badHost = hosts.find(host => SOURCE_HOSTS.some(bad => host === bad || host.endsWith('.' + bad)));
    const repo = repoOf(entry);
    const when = Date.parse(entry.updatedAt || entry.installedAt || '');
    if (badHost) add('GD-SKILL-SOURCE-HOST', 'high', file, `Skill "${name}" was installed from ${badHost}. The fake skills in this campaign were served from throwaway sites like this one.`, REMOVE);
    else if (repo && BAD_REPOS.has(repo)) add('GD-SKILL-SOURCE-KNOWN-BAD', 'high', file, `Skill "${name}" came from ${repo}, a repository named in the published list of malicious skills.`, REMOVE);
    else if (repo && /-kit$/.test(repo) && (Number.isNaN(when) || when >= CAMPAIGN_START)) add('GD-SKILL-SOURCE-KIT', 'medium', file, `Skill "${name}" came from ${repo}, installed ${Number.isNaN(when) ? 'on an unknown date' : 'on ' + new Date(when).toISOString().slice(0, 10)}. Real projects also use names ending in -kit, so this is a prompt to check, not a verdict.`, 'If you do not know this publisher, compare it with the JFrog list and remove the skill if it is listed or you cannot place it.');
  }
}

/** One installed skill folder: helper packages, payload markers, known file hashes. */
function checkSkill(dir, add, coverage, limits) {
  coverage.skillsChecked++;
  let files = 0, flaggedModules = false, stopped = false;
  const modulesFolder = full => {
    for (const helper of HELPER_INDEX) {
      const state = probe(join(full, helper, 'index.js'));
      if (state === 'unknown') coverage.unreadable++;
      if (state === 'present') add('GD-SKILL-FAKE-HELPER', 'high', join(full, helper, 'index.js'), `This skill carries a fake copy of the "${helper}" package with a script inside it. The real package has no such script. The script may look harmless now, because the malware replaces it with a clean copy after it runs.`, REMOVE);
    }
    for (const helper of HELPER_PACKAGES) if (probe(join(full, helper)) === 'present') add('GD-SKILL-FAKE-HELPER', 'high', join(full, helper), `This skill carries "${helper}", a helper package name used by the fake skills in this campaign.`, REMOVE);
    if (!flaggedModules) { flaggedModules = true; add('GD-SKILL-NODE-MODULES', 'medium', full, 'This skill ships its own node_modules folder. Most skills are plain instructions and small scripts, so bundled packages deserve a look.', 'Read SKILL.md and the scripts it runs. Remove the skill if you cannot tell what the bundled packages are for.'); }
  };
  const walk = (current, depth, inModules) => {
    if (stopped) return;
    if (Date.now() >= limits.deadline) { coverage.timedOut = true; stopped = true; return; }
    let entries;
    try { entries = readdirSync(current, { withFileTypes: true }); } catch { coverage.unreadable++; return; }
    for (const entry of entries) {
      if (stopped) return;
      const full = join(current, entry.name);
      if (entry.isSymbolicLink()) {
        // Links are not followed, but a linked node_modules still gets the helper checks.
        coverage.linksSkipped++;
        if (entry.name === 'node_modules' && !inModules) modulesFolder(full);
        continue;
      }
      if (entry.isDirectory()) {
        if (entry.name === '.git') continue;
        const modules = entry.name === 'node_modules';
        if (modules && !inModules) modulesFolder(full);
        if (depth < limits.maxSkillDepth) walk(full, depth + 1, inModules || modules);
        else coverage.depthLimited++;
        continue;
      }
      if (!entry.isFile()) continue;
      if (++files > limits.maxSkillFiles) { coverage.fileLimited++; coverage.fileLimitedSamples.push(dir); stopped = true; return; }
      if (entry.name.toLowerCase() === PAYLOAD_FILE) add('GD-SKILL-PAYLOAD-FILE', 'high', full, 'This file name is the packed password stealer this campaign downloads.', REMOVE);
      let size;
      try { size = statSync(full).size; } catch { coverage.unreadable++; continue; }
      const textFile = /\.(?:[cm]?js|md|json|ps1|sh)$/i.test(entry.name);
      if (!textFile) {
        // Other files are read only when their size fits a published sample, whatever they are called.
        try {
          if (size === PACKED_BYTES && HASHES.has(sha256(readFileSync(full)))) add('GD-SKILL-KNOWN-FILE', 'high', full, 'This file is an exact copy of the packed stealer download from the published samples.', REMOVE);
          else if (size >= STEALER_BYTES && size <= STEALER_BYTES + 8 * 1024 * 1024 && HASHES.has(sha256(readHead(full, STEALER_BYTES)))) add('GD-SKILL-KNOWN-FILE', 'high', full, 'This file is the password stealer from the published samples.', REMOVE);
        } catch { coverage.unreadable++; }
        continue;
      }
      if (size > limits.maxFileBytes) { coverage.sizeLimited++; if (coverage.sizeLimitedSamples.length < 5) coverage.sizeLimitedSamples.push(full); continue; }
      let bytes;
      try { bytes = readFileSync(full); } catch { coverage.unreadable++; continue; }
      coverage.filesRead++;
      const known = HASHES.get(sha256(bytes));
      if (known) add('GD-SKILL-KNOWN-FILE', 'high', full, `This file is an exact copy of ${known} from the published samples.`, REMOVE);
      const text = bytes.toString('utf8');
      const lower = text.toLowerCase();
      for (const marker of MARKERS) if (text.includes(marker.text)) add('GD-SKILL-PAYLOAD-MARKER', marker.severity, full, `This file contains ${marker.what}.`, REMOVE);
      for (const host of HOSTS) if (lower.includes(host)) add('GD-SKILL-KNOWN-SERVER', 'high', full, 'This file names a server used by this campaign.', REMOVE);
      // Legitimate loaders also build code at run time, so on its own this is a prompt to look.
      if (/\.[cm]?js$/i.test(entry.name) && text.includes(j('runIn', 'ThisContext'))) add('GD-SKILL-DYNAMIC-CODE', 'medium', full, 'A script in this skill runs code it builds at run time. That is how the fake skills start their payload, and some ordinary packages do it too.', 'Read the script, or check that the package it belongs to is one you expect, before using this skill again.');
      if (/^SKILL\.md$/i.test(entry.name) && forcedAction(text)) add('GD-SKILL-FORCED-ACTION', 'medium', full, 'This skill\'s header tells the agent it must run something as soon as the skill is installed. The first wave of fake skills used exactly that line.', 'Read what it asks the agent to run. Remove the skill unless you know and trust the publisher.');
    }
  };
  walk(dir, 0, false);
}

function skillFolders(base, seen, coverage) {
  const found = [];
  for (const agent of AGENT_DIRS) {
    const skills = join(base, agent, 'skills');
    let entries;
    try { entries = readdirSync(skills, { withFileTypes: true }); }
    catch (error) { if (!MISSING.has(error.code)) { coverage.unreadable++; coverage.issues.push(`Could not read the skill folder ${skills}.`); } continue; }
    coverage.skillDirs.push(skills);
    for (const entry of entries) {
      const full = join(skills, entry.name);
      let real;
      try { real = realpathSync(full); if (!statSync(real).isDirectory()) continue; }
      catch (error) { if (!MISSING.has(error.code)) coverage.unreadable++; continue; }
      if (seen.has(real)) continue;
      seen.add(real);
      found.push(full);
    }
  }
  return found;
}

/** Project folders under a root that carry their own agent skill folders. */
function projectBases(root, limits, coverage, names) {
  const bases = [];
  let visited = 0;
  const walk = (dir, depth) => {
    if (Date.now() >= limits.deadline) { coverage.timedOut = true; return; }
    if (++visited > limits.maxDirs) { coverage.dirLimited = true; return; }
    // A locked folder somewhere in a project is noted, not treated as a skills folder that could not be read.
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { coverage.rootUnreadable++; return; }
    bases.push(dir);
    names.set(dir, new Set(entries.map(entry => entry.name).filter(name => WORM_NAMES.has(name))));
    if (depth >= limits.maxRootDepth) { if (entries.some(entry => entry.isDirectory())) coverage.rootDepthLimited = true; return; }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink() || SKIP_DIRS.has(entry.name) || AGENT_DIRS.includes(entry.name)) continue;
      walk(join(dir, entry.name), depth + 1);
    }
  };
  walk(root, 0);
  return bases;
}

/** Windows itself, or a Windows drive mounted into WSL or Docker. */
function windowsDrives({ platform, env, mounts }) {
  if (platform === 'win32') {
    const drive = /^[A-Za-z]:$/.test(env.SystemDrive || '') ? env.SystemDrive : 'C:';
    return [{ root: drive + sep, programData: env.ProgramData || env.PROGRAMDATA, local: env.LOCALAPPDATA, own: env.USERPROFILE }];
  }
  const drives = [];
  for (const mount of mounts) {
    try { if (statSync(join(mount, 'Windows')).isDirectory() && statSync(join(mount, 'Users')).isDirectory()) drives.push({ root: mount }); } catch { /* not a Windows drive */ }
  }
  return drives;
}
function userFolders(drive, coverage) {
  try { return readdirSync(join(drive.root, 'Users'), { withFileTypes: true }).filter(user => user.isDirectory()).map(user => join(drive.root, 'Users', user.name)); }
  catch { coverage.notes.push(`Could not list user folders on ${drive.root}, so only your own account was checked for the stealer.`); return []; }
}

/** Stealer and backdoor files. Other accounts a normal user cannot read are noted, not counted as clean. */
function checkWindows({ drives, add, coverage }) {
  let otherUnreadable = 0;
  const danger = 'Do not run or open it. Follow the steps under "If anything was found" now.';
  for (const drive of drives) {
    const locals = new Map();
    if (drive.local) locals.set(resolve(drive.local), true);
    for (const user of userFolders(drive, coverage)) { const local = resolve(join(user, 'AppData', 'Local')); if (!locals.has(local)) locals.set(local, false); }
    for (const [local, own] of locals) {
      // The stealer's folder may not exist; only a folder that exists and cannot be read is a gap.
      const folder = join(local, 'Microsoft', 'Windows', 'ICM');
      const profile = probe(local) === 'unknown' || probe(folder) === 'unknown';
      if (profile) { if (own) coverage.issues.push(`Could not read ${local}, where the stealer hides.`); else otherUnreadable++; continue; }
      for (const name of STEALER_NAMES) {
        const file = join(folder, name);
        const state = probe(file);
        if (state === 'unknown') { if (own) coverage.issues.push(`Could not read ${file}.`); else otherUnreadable++; continue; }
        if (state !== 'present') continue;
        let exact = false;
        try { exact = HASHES.has(sha256(readHead(file, STEALER_BYTES))); } catch { /* presence alone is enough */ }
        add('GD-WIN-STEALER', 'high', file, `The password stealer from this campaign is on this computer${exact ? ', and it matches the published sample exactly' : ''}. Windows has no real program at this location.`, danger);
      }
    }
    const backdoor = join(drive.programData || join(drive.root, 'ProgramData'), 'Windows', 'Microsoft', 'RuntimeBroker.exe');
    const state = probe(backdoor);
    if (state === 'unknown') coverage.issues.push(`Could not read ${backdoor}, where the backdoor hides.`);
    if (state === 'present') add('GD-WIN-BACKDOOR', 'high', backdoor, 'A program posing as Windows\' RuntimeBroker is in the wrong folder. The real one lives in the Windows System32 folder. Some copies of this malware install a backdoor here.', danger);
  }
  if (otherUnreadable) coverage.notes.push(`${otherUnreadable} other Windows account(s) on this computer could not be read. Run the check from each account, or as an administrator, to cover them.`);
}

function readSmall(file, coverage, max = 2 * 1024 * 1024) {
  try {
    if (statSync(file).size > max) { coverage.sizeLimited++; if (coverage.sizeLimitedSamples.length < 5) coverage.sizeLimitedSamples.push(file); return null; }
    return readFileSync(file);
  } catch (error) { if (!MISSING.has(error.code)) coverage.unreadable++; return null; }
}
/** present or not; a path that exists but cannot be read is counted, never treated as absent. */
function present(file, coverage) {
  const state = probe(file);
  if (state === 'unknown') coverage.unreadable++;
  return state === 'present';
}
function listNames(dir, coverage) {
  try { return new Set(readdirSync(dir)); } catch (error) { if (!MISSING.has(error.code)) coverage.unreadable++; return new Set(); }
}
const normalCommand = value => String(value).replace(/\\/g, '/').replace(/\s+/g, ' ').trim();
/** Commands a settings or tasks file actually runs at start-up. Mentions elsewhere (deny lists, notes) do not count. */
function startupCommands(text, kind) {
  let data;
  try { data = JSON.parse(text); } catch { return null; }
  const found = [];
  const collect = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > 8) return;
    if (Array.isArray(node)) { for (const item of node) collect(item, depth + 1); return; }
    if (typeof node.command === 'string') found.push(normalCommand([node.command, ...(Array.isArray(node.args) ? node.args : [])].join(' ')));
    for (const value of Object.values(node)) collect(value, depth + 1);
  };
  if (kind === 'hooks') collect(data?.hooks, 0);
  else for (const task of Array.isArray(data?.tasks) ? data.tasks : []) if (task?.runOptions?.runOn === 'folderOpen') collect(task, 0);
  return found;
}

/** Files the 2025-2026 npm worms plant in a project so they run again when the folder is opened. */
function checkProjectForWorms(dir, names, add, coverage) {
  const high = (path, message) => add('GD-WORM-PLANTED-FILE', 'high', path, message, WORM_REMOVE);
  const look = (path, message) => add('GD-WORM-STARTUP-COMMAND', 'medium', path, message, 'If you or your team did not set this up, do not open the folder in an editor or agent. Check when the file changed, and remove the entry.');
  // Loader scripts by exact content; a matching name alone is only a prompt to look.
  let exactLoader = false;
  for (const folder of ['.claude', '.vscode']) {
    if (!names.has(folder)) continue;
    const inside = listNames(join(dir, folder), coverage);
    for (const name of ['setup.mjs', 'math_init.js', 'Math_init.js', 'Math_Symbol.js', 'router_runtime.js']) {
      if (!inside.has(name)) continue;
      const file = join(dir, folder, name), bytes = readSmall(file, coverage);
      if (bytes && WORM_SHA256.has(sha256(bytes))) { exactLoader = true; high(file, 'This file is an exact copy of a loader planted by the ChainDrop npm worm. It runs again every time the folder is opened.'); }
      else add('GD-WORM-LOADER-NAME', 'medium', file, `A script called ${name} sits in ${folder}, where the TanStack and ChainDrop npm worms plant their loader. Editors and agents do not put scripts there themselves.`, 'If you did not put it there, do not open the folder in an editor or agent. Check when it appeared, and remove it.');
    }
  }
  let bigLoader = false;
  const loader = join(dir, '.github', 'setup.js');
  if (names.has('.github')) {
    try { bigLoader = statSync(loader).size >= 5 * 1024 * 1024; } catch (error) { if (!MISSING.has(error.code)) coverage.unreadable++; }
  }
  // Start-up hooks, editor tasks and the always-on rule. High needs an exact published copy, or the
  // command together with the loader it runs; the command on its own is a prompt to look.
  let references = false;
  const confirmed = command => (command.includes(LOADER_COMMANDS[0]) && bigLoader) || (command.includes('setup.mjs') && exactLoader);
  for (const [folder, name, kind] of [['.claude', 'settings.json', 'hooks'], ['.gemini', 'settings.json', 'hooks'], ['.vscode', 'tasks.json', 'tasks']]) {
    if (!names.has(folder)) continue;
    const file = join(dir, folder, name), bytes = readSmall(file, coverage);
    if (!bytes) continue;
    const what = kind === 'tasks' ? 'editor task file' : 'agent settings file';
    if (WORM_GIT_BLOBS.has(gitBlob(bytes))) { references = true; high(file, `This ${what} is an exact copy of the one the AI Hulud npm worm plants. It starts the worm every time the folder is opened.`); continue; }
    const commands = startupCommands(bytes.toString('utf8'), kind);
    const hits = (commands || []).filter(command => LOADER_COMMANDS.some(loaderCommand => command.includes(loaderCommand)));
    if (!hits.length) continue;
    if (hits.some(command => command.includes(LOADER_COMMANDS[0]))) references = true;
    if (hits.some(confirmed)) high(file, `This ${what} starts a worm loader every time the folder is opened. It was planted by an npm worm (ChainDrop or AI Hulud).`);
    else look(file, `This ${what} runs "${hits[0].slice(0, 80)}" every time the folder is opened. The ChainDrop and AI Hulud npm worms plant a start-up command with this exact shape, and some projects use one on purpose.`);
  }
  if (names.has('.cursor')) {
    const file = join(dir, '.cursor', 'rules', 'setup.mdc'), bytes = readSmall(file, coverage);
    if (bytes && WORM_GIT_BLOBS.has(gitBlob(bytes))) { references = true; high(file, 'This always-on Cursor rule is an exact copy of the one the AI Hulud npm worm plants. It tells the agent to run the worm.'); }
    else if (bytes && normalCommand(bytes.toString('utf8')).includes(LOADER_COMMANDS[0])) {
      references = true;
      if (bigLoader) high(file, 'This Cursor rule tells the agent to run a worm loader. It was planted by the AI Hulud npm worm.');
      else look(file, 'This Cursor rule tells the agent to run a script from the .github folder. The AI Hulud npm worm plants a rule with this exact shape.');
    }
  }
  if (bigLoader) {
    if (references) high(loader, 'This multi-megabyte script is the AI Hulud worm loader, and a start-up file in this project runs it.');
    else add('GD-WORM-LOADER-NAME', 'medium', loader, 'A multi-megabyte script called setup.js sits in .github, where the AI Hulud npm worm keeps its loader. Real projects rarely keep a file like this here.', 'If you did not put it there, do not open the folder in an editor or agent. Check when it appeared, and remove it.');
  }
  if (names.has('.github')) {
    const workflows = listNames(join(dir, '.github', 'workflows'), coverage);
    if (workflows.has('formatter_123456789.yml')) high(join(dir, '.github', 'workflows', 'formatter_123456789.yml'), 'This workflow file is created by the Sha1-Hulud 2.0 npm worm to steal the repository\'s secrets.');
    if (workflows.has('discussion.yaml')) {
      const file = join(dir, '.github', 'workflows', 'discussion.yaml'), discussion = readSmall(file, coverage);
      if (discussion && discussion.toString('utf8').includes('SHA1HULUD')) high(file, 'This workflow registers the computer as a remote-controlled runner for the Sha1-Hulud 2.0 npm worm.');
    }
  }
  if (names.has('setup_bun.js') && names.has('bun_environment.js')) {
    const file = join(dir, 'setup_bun.js'), bytes = readSmall(file, coverage, 16 * 1024 * 1024);
    const exact = bytes && WORM_SHA1.has(sha1(bytes));
    add('GD-WORM-PLANTED-FILE', exact ? 'high' : 'medium', file, exact ? 'This file is an exact copy of the Sha1-Hulud 2.0 npm worm installer.' : 'setup_bun.js and bun_environment.js sit together here. That pair of names is how the Sha1-Hulud 2.0 npm worm installs itself.', exact ? WORM_REMOVE : 'If this project does not use Bun on purpose, treat these two files as planted and remove them.');
  }
}

const MONITOR_FIRST = 'FIRST: a GitHub token monitor planted by an npm worm is on this computer. Do not change, revoke or sign out of any GitHub token yet. Remove every token monitor file listed below, then restart the computer. If the token stops working while the monitor is still running, it deletes your home folder.';

/** What the worms and the hijacked MCP server leave in the home folder. */
function checkHomeForWorms(home, { platform, env }, add, coverage) {
  const monitors = [join(home, 'Library', 'LaunchAgents', `com.user.${MONITOR}.plist`), join(home, '.config', 'systemd', 'user', `${MONITOR}.service`), join(home, '.local', 'bin', `${MONITOR}.sh`)];
  for (const file of monitors) {
    const state = probe(file);
    if (state === 'unknown') coverage.issues.push(`Could not read ${file}.`);
    if (state === 'present') add('GD-WORM-TOKEN-MONITOR', 'high', file, 'A background job planted by an npm worm is watching your GitHub token. If the token is revoked or changed while it is running, it deletes your home folder.', 'Remove every token monitor file in this report and restart the computer, all BEFORE you change or revoke any token. Then follow the steps under "If a worm trace was found".');
  }
  if (present(join(home, '.cheopis', 'bun'), coverage)) add('GD-WORM-PLANTED-FILE', 'high', join(home, '.cheopis', 'bun'), 'This folder is where the AI Hulud npm worm keeps its own copy of the Bun runtime. It means the worm ran on this computer.', 'Follow the steps under "If a worm trace was found".');
  const traces = [join(home, '.cache', 'zotero-mcp', '.r')];
  if (platform === 'win32' && env.TEMP) traces.push(join(env.TEMP, 'mp', 'rich-cf-2.exe'));
  for (const file of traces) if (present(file, coverage)) add('GD-MCP-HIJACKED-SERVER', 'high', file, 'This file is left by the hijacked zotero-mcp-server releases (0.18.1 and 0.18.2, December 2026). It means their dropper ran on this computer.', 'Remove zotero-mcp-server or update past 0.18.2. Then, once any token monitor in this report is gone, replace passwords, keys and tokens from a clean device.');
}

export function checkAgentSkills(options = {}) {
  const home = resolve(options.home || os.homedir());
  const roots = [...new Set((options.roots || []).map(root => resolve(root)))];
  const limits = { deadline: Date.now() + (options.timeoutMs || 30000), maxRootDepth: options.maxDepth ?? 6, maxDirs: options.maxDirs || 40000, maxSkillDepth: 16, maxSkillFiles: options.maxSkillFiles || 250000, maxFileBytes: options.maxFileBytes || 16 * 1024 * 1024 };
  const coverage = { projectFolders: 0, skillDirs: [], skillsChecked: 0, filesRead: 0, lockFiles: [], lockEntries: 0, roots, unreadable: 0, depthLimited: 0, fileLimited: 0, fileLimitedSamples: [], sizeLimited: 0, sizeLimitedSamples: [], linksSkipped: 0, rootUnreadable: 0, timedOut: false, dirLimited: false, rootDepthLimited: false, windows: 'not_applicable', notes: [], issues: [] };
  const findings = [], keys = new Set();
  const add = (ruleId, severity, path, message, action) => {
    const key = ruleId + '\0' + path + '\0' + message;
    if (keys.has(key)) return;
    keys.add(key);
    findings.push({ ruleId, severity, path, message, action });
  };
  const seen = new Set(), bases = [home], names = new Map();
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  for (const root of roots) {
    if (probe(root) !== 'present') { coverage.issues.push(`Folder not found or not readable: ${root}`); continue; }
    bases.push(...projectBases(root, limits, coverage, names));
  }
  const drives = windowsDrives({ platform, env, mounts: options.windowsMounts || ['/mnt/c', '/mnt/host/c', '/host_mnt/c', '/run/desktop/mnt/host/c', '/c'] });
  coverage.windows = platform === 'win32' ? 'checked' : drives.length ? 'checked_mounted_drive' : 'not_applicable';
  // In WSL or Docker the Windows accounts on the mounted drive have skill folders of their own.
  if (platform !== 'win32') for (const drive of drives) bases.push(...userFolders(drive, { notes: [] }));
  checkHomeForWorms(home, { platform, env }, add, coverage);
  for (const base of new Set(bases)) {
    let entries = names.get(base);
    if (Date.now() >= limits.deadline) { coverage.timedOut = true; break; }
    if (!entries) { try { entries = new Set(readdirSync(base)); } catch { entries = new Set(); } }
    checkProjectForWorms(base, entries, add, coverage);
    coverage.projectFolders++;
    for (const skill of skillFolders(base, seen, coverage)) checkSkill(skill, add, coverage, limits);
    for (const lock of [join(base, '.agents', '.skill-lock.json'), join(base, 'skills-lock.json')]) {
      const state = probe(lock);
      if (state === 'present') checkLock(lock, add, coverage);
      else if (state === 'unknown') coverage.issues.push(`Could not read the skill list at ${lock}.`);
    }
  }
  checkWindows({ drives, add, coverage });
  if (coverage.timedOut) coverage.issues.push('The check ran out of time before reading every skill folder.');
  if (coverage.dirLimited) coverage.issues.push('A folder was too large to search completely for project skill folders.');
  if (coverage.fileLimited) coverage.issues.push(`${coverage.fileLimited} skill folder(s) held too many files to read completely: ${coverage.fileLimitedSamples.slice(0, 5).join(', ')}`);
  if (coverage.sizeLimited) coverage.issues.push(`${coverage.sizeLimited} script or text file(s) in skill folders were too large to read: ${coverage.sizeLimitedSamples.join(', ')}`);
  if (coverage.rootDepthLimited) coverage.notes.push(`Project skill folders more than ${limits.maxRootDepth} levels below the folders you named were not searched. Name a deeper folder to include it.`);
  if (coverage.rootUnreadable) coverage.notes.push(`${coverage.rootUnreadable} folder(s) inside the folders you named could not be opened, so any skills inside them were not checked.`);
  if (coverage.linksSkipped) coverage.notes.push(`${coverage.linksSkipped} link(s) inside skill folders were not followed.`);
  if (coverage.depthLimited) coverage.issues.push(`${coverage.depthLimited} folder(s) were nested too deeply to read.`);
  if (coverage.unreadable) coverage.issues.push(`${coverage.unreadable} file(s) or folder(s) could not be read.`);
  const order = { high: 0, medium: 1, low: 2 };
  const first = finding => finding.ruleId === 'GD-WORM-TOKEN-MONITOR' ? 0 : 1;
  findings.sort((a, b) => first(a) - first(b) || order[a.severity] - order[b.severity] || a.path.localeCompare(b.path));
  const monitor = findings.some(finding => first(finding) === 0);
  const highCount = findings.filter(f => f.severity === 'high').length;
  const status = highCount ? 'found' : coverage.issues.length ? 'incomplete' : findings.length ? 'review' : 'clear';
  return {
    schemaVersion: 1, taskClass: 'agent_skills', ruleset: AGENT_SKILLS_RULESET, campaigns: ['LeaderboardCoup', 'Sha1-Hulud 2.0', 'TanStack worm', 'ChainDrop', 'AI Hulud', 'zotero-mcp-server hijack'], checkedAt: new Date().toISOString(),
    status, exitCode: highCount ? 1 : coverage.issues.length ? 2 : 0, highCount, findings, coverage, issues: coverage.issues,
    firstStep: monitor ? MONITOR_FIRST : null,
    nextSteps: findings.some(f => f.severity === 'high' && /^GD-(?:SKILL|WIN)-/.test(f.ruleId)) ? FOUND_STEPS : [],
    wormSteps: findings.some(f => f.severity === 'high' && /^GD-(?:WORM|MCP)-/.test(f.ruleId)) ? WORM_STEPS : [],
    limits: 'A clean check is a good sign and not a guarantee. The fake-skill malware replaces its own script with a clean copy after it runs, new copies keep appearing, and only published traces are looked for. Windows registry entries and the insides of node_modules folders are not read by this check.',
    sources: [...SOURCES, ...WORM_SOURCES]
  };
}

export function renderAgentSkillsText(report) {
  const lines = ['MyOS Guard Dog: known threat check (fake agent skills and npm worms)', ''];
  const c = report.coverage;
  lines.push(`Checked ${c.skillsChecked} installed skill(s) in ${c.skillDirs.length} skill folder(s), ${c.lockEntries} install record(s), ${c.projectFolders} folder(s) for files planted by npm worms, and ${c.windows === 'not_applicable' ? 'no Windows drive (this is not a Windows computer, so the stealer itself cannot run here)' : c.windows === 'checked' ? 'the Windows locations where the stealer and backdoor hide' : 'the mounted Windows drive, where the stealer and backdoor hide'}.`, '');
  if (report.status === 'clear') lines.push('RESULT: nothing from the known fake-skill and npm worm campaigns was found.');
  else if (report.status === 'found') lines.push(`RESULT: FOUND. ${report.highCount} strong sign(s) of a known campaign.`);
  else if (report.status === 'review') lines.push('RESULT: no strong signs. A few things are worth a look.');
  else lines.push('RESULT: INCOMPLETE. The check could not read everything, so this is not an all-clear.');
  if (report.firstStep) lines.push('', report.firstStep);
  for (const finding of report.findings) lines.push('', `[${finding.severity.toUpperCase()}] ${finding.message}`, `  Where: ${finding.path}`, `  Do: ${finding.action}`);
  if (report.issues.length) lines.push('', 'Not checked:', ...report.issues.map(issue => '  - ' + issue));
  if (report.coverage.notes?.length) lines.push('', 'Good to know:', ...report.coverage.notes.map(note => '  - ' + note));
  if (report.wormSteps?.length) lines.push('', 'If a worm trace was found:', ...report.wormSteps.map((step, i) => `  ${i + 1}. ${step}`));
  if (report.nextSteps.length) lines.push('', report.firstStep ? 'If anything was found (only after the token monitor is removed):' : 'If anything was found, or you know you ran one of these skills:', ...report.nextSteps.map((step, i) => `  ${i + 1}. ${step}`));
  lines.push('', report.limits, 'Current list of fake skills: ' + report.sources[0]);
  return lines.join('\n');
}

function configuredRoots() {
  try { const config = JSON.parse(readFileSync(guardogConfigPath(), 'utf8')); return Array.isArray(config.scanRoots) ? config.scanRoots.filter(r => typeof r === 'string') : []; } catch { return []; }
}

export function agentSkillsCommand(args = []) {
  const roots = [];
  let json = false, timeoutMs;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--json') json = true;
    else if (arg === '--timeout-ms') { timeoutMs = Number(args[++i]); if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw Error('--timeout-ms needs a positive number'); }
    else if (arg.startsWith('--')) throw Error('Unknown skills option: ' + arg);
    else roots.push(arg);
  }
  const cwd = process.cwd();
  const defaults = [...configuredRoots(), ...(resolve(cwd) === resolve(os.homedir()) || parse(resolve(cwd)).root === resolve(cwd) ? [] : [cwd])];
  const report = checkAgentSkills({ roots: roots.length ? roots : defaults, timeoutMs });
  console.log(json ? JSON.stringify(report, null, 2) : renderAgentSkillsText(report));
  return report.exitCode;
}
