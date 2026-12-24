// Agent tool check: are the AI coding tools on this computer, the packages their MCP
// servers launch, and the editor extensions installed known to be vulnerable or malicious?
// Read-only on disk. Uses the network: OSV advisories, the npm and PyPI registries for the
// version an unpinned launch would run today, and Microsoft's list of extensions it removed
// from the VS Code Marketplace. Only public package names and versions are sent.
// A lookup that fails makes the result incomplete, never clean.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import os from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';

export const AGENT_TOOLS_RULESET = '2026-12-24';
const OSV = 'https://api.osv.dev/v1/query';
const REMOVED_EXTENSIONS = 'https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md';
const TOOLS = new Map([
  ['@anthropic-ai/claude-code', 'Claude Code'], ['@google/gemini-cli', 'Gemini CLI'], ['@openai/codex', 'Codex CLI'], ['@github/copilot', 'GitHub Copilot CLI'],
  ['opencode-ai', 'opencode'], ['mcp-remote', 'mcp-remote'], ['@modelcontextprotocol/inspector', 'MCP Inspector'], ['@playwright/mcp', 'Playwright MCP']
]);
const EDITORS = [['.vscode', 'VS Code', true], ['.vscode-insiders', 'VS Code Insiders', true], ['.cursor', 'Cursor', false], ['.windsurf', 'Windsurf', false], ['.vscode-oss', 'VSCodium', false]];
const EXACT = /^\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.-]+)?$/;
const MISSING = new Set(['ENOENT', 'ENOTDIR']);

function list(dir, coverage) {
  try { return readdirSync(dir, { withFileTypes: true }); }
  catch (error) { if (!MISSING.has(error.code)) coverage.notes.push(`Could not read ${dir}.`); return []; }
}
/** Settings files may carry comments and trailing commas. Strings are left untouched. */
export function stripJsonComments(text) {
  let out = '', inString = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i], next = text[i + 1];
    if (inString) { out += char; if (char === '\\') out += text[++i] ?? ''; else if (char === '"') inString = false; continue; }
    if (char === '"') { inString = true; out += char; continue; }
    if (char === '/' && next === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (char === '/' && next === '*') { const end = text.indexOf('*/', i + 2); i = end < 0 ? text.length : end + 1; continue; }
    out += char;
  }
  return out.replace(/,(\s*[}\]])/g, '$1');
}
/** quiet: a missing or odd file is simply not a match. Otherwise an existing file we cannot use is a gap. */
function readJson(file, coverage, { quiet = false } = {}) {
  const gap = message => { if (!quiet) coverage.issues.push(message); return null; };
  let text;
  try { if (statSync(file).size > 8 * 1024 * 1024) return gap(`${file} is too large to read, so the servers it starts were not checked.`); text = readFileSync(file, 'utf8'); }
  catch (error) { return MISSING.has(error.code) ? null : gap(`Could not read ${file}, so the servers it starts were not checked.`); }
  try { return JSON.parse(text); } catch { /* try again without comments */ }
  try { return JSON.parse(stripJsonComments(text.replace(/^\uFEFF/, ''))); } catch { return gap(`${file} could not be understood, so the servers it starts were not checked.`); }
}
function compareVersions(a, b) {
  const parts = value => String(value).split(/[-+]/)[0].split('.').map(Number);
  const x = parts(a), y = parts(b);
  for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
  // 1.0.0-beta comes before 1.0.0.
  const pre = value => /^\d+\.\d+\.\d+-/.test(String(value)) ? 0 : 1;
  return pre(a) - pre(b);
}

/** Agent command-line tools installed with npm, in the npx cache, or by Claude Code's own installer. */
function installedTools({ home, platform, env, execPath, systemRoots }, coverage) {
  const roots = new Set();
  const prefix = dirname(execPath);
  if (platform === 'win32') { roots.add(join(prefix, 'node_modules')); if (env.APPDATA) roots.add(join(env.APPDATA, 'npm', 'node_modules')); }
  else { roots.add(join(dirname(prefix), 'lib', 'node_modules')); for (const dir of systemRoots || ['/opt/homebrew/lib/node_modules', '/usr/local/lib/node_modules']) roots.add(dir); }
  for (const dir of [join(home, '.npm-global', 'lib', 'node_modules'), join(home, '.local', 'lib', 'node_modules'), join(home, '.bun', 'install', 'global', 'node_modules')]) roots.add(dir);
  for (const version of list(join(home, '.nvm', 'versions', 'node'), coverage)) roots.add(join(home, '.nvm', 'versions', 'node', version.name, 'lib', 'node_modules'));
  const npx = platform === 'win32' && env.LOCALAPPDATA ? join(env.LOCALAPPDATA, 'npm-cache', '_npx') : join(home, '.npm', '_npx');
  for (const entry of list(npx, coverage)) roots.add(join(npx, entry.name, 'node_modules'));
  const found = new Map();
  for (const root of roots) {
    for (const name of TOOLS.keys()) {
      const manifest = readJson(join(root, ...name.split('/'), 'package.json'), coverage, { quiet: true });
      if (manifest?.name === name && EXACT.test(manifest.version || '')) found.set(`${name}@${manifest.version}`, { ecosystem: 'npm', name, version: manifest.version, label: TOOLS.get(name), path: join(root, ...name.split('/')) });
    }
  }
  // Claude Code's own installer keeps each version as a file named after it; the newest is the one in use.
  const native = list(join(home, '.local', 'share', 'claude', 'versions'), coverage).map(entry => entry.name).filter(name => EXACT.test(name)).sort(compareVersions).pop();
  if (native) found.set(`@anthropic-ai/claude-code@${native}`, { ecosystem: 'npm', name: '@anthropic-ai/claude-code', version: native, label: 'Claude Code', path: join(home, '.local', 'share', 'claude', 'versions', native) });
  return [...found.values()];
}

/**
 * "name", "name@1.2.3", "@scope/name@1.2.3", "name==1.2.3", "name[extra]".
 * null for paths, URLs and git sources. A range or tag other than "latest" is marked unresolved:
 * the version it would run cannot be known from here, and "latest" must not stand in for it.
 */
export function parsePackageSpec(spec, ecosystem) {
  if (typeof spec !== 'string' || !spec || spec.length > 214 || /^[./~\\]|:|\s/.test(spec)) return null;
  let name = spec, version = null, unresolved = false;
  const pinned = ecosystem === 'PyPI' ? spec.match(/^([A-Za-z0-9._-]+(?:\[[^\]]*\])?)(===|==|@|[<>~!]=?)(.+)$/) : spec.match(/^(@?[^@]+)@([^@]+)$/);
  if (pinned) {
    name = pinned[1];
    const wanted = ecosystem === 'PyPI' ? pinned[3] : pinned[2], exactOperator = ecosystem !== 'PyPI' || pinned[2] === '==' || pinned[2] === '@';
    if (exactOperator && EXACT.test(wanted)) version = wanted;
    else if (!(exactOperator && wanted === 'latest')) unresolved = true;
  }
  name = name.replace(/\[.*\]$/, '');
  const valid = ecosystem === 'PyPI' ? /^[A-Za-z0-9][A-Za-z0-9._-]*$/ : /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;
  if (!valid.test(name)) return null;
  return unresolved ? { ecosystem, name, version: null, unresolved: 'it asks for a version range or tag' } : { ecosystem, name, version };
}

// Flags that take no value. Any other flag might take the next word as its value, so the
// launch is reported as not checked instead of guessing which word is the package.
const PLAIN_FLAGS = new Set(['-y', '--yes', '-q', '--quiet', '-n', '--no', '--no-install', '--offline', '--prefer-offline', '--prefer-online', '--isolated', '--no-cache', '--native-tls', '--silent', '--bun', '-v', '--verbose']);
const PACKAGE_FLAGS = { npm: new Set(['-p', '--package']), PyPI: new Set(['--from']) };

/**
 * What one MCP server entry would run: {ecosystem, name, version} for a registry package or an
 * installed package, {unresolved: reason} when it starts a package we cannot name safely, or
 * null when it does not start a registry package at all (a web address, a local script, Docker).
 */
export function mcpLaunch(server, coverage) {
  if (!server || typeof server !== 'object' || typeof server.command !== 'string') return null;
  let words = [server.command, ...(Array.isArray(server.args) ? server.args.filter(arg => typeof arg === 'string') : [])];
  const tool = word => basename(word.replace(/\\/g, '/')).toLowerCase().replace(/\.(?:cmd|exe|bat|ps1)$/, '');
  if (tool(words[0]) === 'cmd') {
    const at = words.findIndex((word, i) => i > 0 && /^\/c$/i.test(word));
    if (at > 0 && words.slice(1, at).every(word => /^\/[a-z]$/i.test(word))) words = words.slice(at + 1);
  }
  if (!words.length) return null;
  const runner = tool(words[0]);
  let rest = words.slice(1), ecosystem;
  if (runner === 'npx' || runner === 'bunx') ecosystem = 'npm';
  else if ((runner === 'pnpm' || runner === 'yarn') && rest[0] === 'dlx') { ecosystem = 'npm'; rest = rest.slice(1); }
  else if (runner === 'npm' && (rest[0] === 'exec' || rest[0] === 'x')) return { unresolved: 'npm exec may run a local command or a package' };
  else if (runner === 'uvx') ecosystem = 'PyPI';
  else if (runner === 'pipx' && rest[0] === 'run') { ecosystem = 'PyPI'; rest = rest.slice(1); }
  else if (runner === 'uv' && rest[0] === 'tool' && rest[1] === 'run') { ecosystem = 'PyPI'; rest = rest.slice(2); }
  if (ecosystem) {
    let spec;
    for (let i = 0; i < rest.length && spec === undefined; i++) {
      const word = rest[i], [flag, inline] = word.startsWith('--') && word.includes('=') ? [word.slice(0, word.indexOf('=')), word.slice(word.indexOf('=') + 1)] : [word, undefined];
      if (word === '--') { spec = rest[i + 1] ?? null; break; }
      if (!word.startsWith('-')) { spec = word; break; }
      if (PACKAGE_FLAGS[ecosystem].has(flag)) { spec = inline ?? rest[i + 1] ?? null; break; }
      if (inline === undefined && PLAIN_FLAGS.has(flag)) continue;
      return { unresolved: `it uses the option ${flag}, so the package it starts cannot be told apart from that option's value` };
    }
    if (!spec) return { unresolved: 'no package name was found in its command' };
    return parsePackageSpec(spec, ecosystem) || { unresolved: 'it starts something that is not a registry package name (a path, an address or a git source)' };
  }
  // A script inside node_modules: read the installed package's own name and version.
  for (const word of words) {
    const normal = word.replace(/\\/g, '/'), at = normal.lastIndexOf('/node_modules/');
    if (at < 0) continue;
    const tail = normal.slice(at + 14).split('/');
    const name = tail[0].startsWith('@') ? tail.slice(0, 2).join('/') : tail[0];
    const manifest = readJson(join(normal.slice(0, at + 14), ...name.split('/'), 'package.json'), coverage, { quiet: true });
    if (manifest?.name === name && EXACT.test(manifest.version || '')) return { ecosystem: 'npm', name, version: manifest.version, installed: true };
  }
  return null;
}

/** Scopes and registries the user's npm settings send somewhere other than the public registry. */
function privateRegistries(home) {
  const result = { scopes: new Set(), all: false };
  let text;
  try { text = readFileSync(join(home, '.npmrc'), 'utf8'); } catch (error) { if (!MISSING.has(error.code)) result.all = true; return result; }
  for (const line of text.split('\n')) {
    const scoped = line.match(/^\s*(@[^:\s]+):registry\s*=\s*(\S+)/), general = line.match(/^\s*registry\s*=\s*(\S+)/);
    if (scoped && !/registry\.npmjs\.org/.test(scoped[2])) result.scopes.add(scoped[1].toLowerCase());
    if (general && !/registry\.npmjs\.org/.test(general[1])) result.all = true;
  }
  return result;
}

function mcpServers({ home, roots, platform, env }, coverage) {
  const files = [join(home, '.claude.json'), join(home, '.cursor', 'mcp.json'), join(home, '.codeium', 'windsurf', 'mcp_config.json'), join(home, '.gemini', 'settings.json')];
  files.push(platform === 'win32' && env.APPDATA ? join(env.APPDATA, 'Claude', 'claude_desktop_config.json') : platform === 'darwin' ? join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json') : join(home, '.config', 'Claude', 'claude_desktop_config.json'));
  for (const root of roots) {
    try { if (!statSync(root).isDirectory()) throw Error('not a folder'); } catch { coverage.issues.push(`Folder not found or not readable: ${root}`); continue; }
    const all = [root, ...list(root, coverage).filter(entry => entry.isDirectory() && !entry.name.startsWith('.') && entry.name !== 'node_modules').map(entry => join(root, entry.name))];
    if (all.length > 400) coverage.notes.push(`${root} has ${all.length} folders; only the first 400 were searched for MCP settings files.`);
    const folders = all.slice(0, 400);
    for (const folder of folders) files.push(join(folder, '.mcp.json'), join(folder, '.vscode', 'mcp.json'), join(folder, '.cursor', 'mcp.json'));
  }
  const launches = [];
  for (const file of new Set(files)) {
    const data = readJson(file, coverage);
    if (!data || typeof data !== 'object') continue;
    coverage.mcpConfigs.push(file);
    const groups = [data.mcpServers, data.servers];
    if (data.projects && typeof data.projects === 'object') for (const project of Object.values(data.projects)) groups.push(project?.mcpServers);
    for (const group of groups) {
      if (!group || typeof group !== 'object') continue;
      for (const [server, entry] of Object.entries(group)) {
        coverage.mcpServers++;
        const launch = mcpLaunch(entry, coverage);
        if (launch?.unresolved) coverage.unchecked.push(`"${server}" in ${file}: ${launch.unresolved}.`);
        else if (launch) launches.push({ ...launch, server, config: file });
      }
    }
  }
  return launches;
}

function installedExtensions(home, coverage) {
  const found = [];
  for (const [folder, editor, microsoft] of EDITORS) {
    const dir = join(home, folder, 'extensions');
    const obsolete = readJson(join(dir, '.obsolete'), coverage, { quiet: true }) || {};
    for (const entry of list(dir, coverage)) {
      if (obsolete[entry.name]) continue; // uninstalled, waiting for the editor to clean it up
      const match = entry.isDirectory() && entry.name.match(/^([A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9][A-Za-z0-9._-]*?)-(\d+\.\d+\.\d+.*)$/);
      if (!match) continue;
      let installed = null;
      try { const stat = statSync(join(dir, entry.name)); installed = stat.birthtimeMs || stat.mtimeMs; } catch { /* unknown */ }
      found.push({ id: match[1].toLowerCase(), version: match[2], editor, microsoft, installed, path: join(dir, entry.name) });
    }
  }
  return found;
}

/** Extension identifiers Microsoft removed as malware. Other removal types (spam, untrustworthy) are not alarms. */
export function parseRemovedExtensions(markdown) {
  const malware = new Map();
  for (const line of String(markdown).split('\n')) {
    const cells = line.split('|').map(cell => cell.trim());
    if (cells.length < 5 || !/\bmalware\b/i.test(cells[3]) || !/^[A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9._-]+$/.test(cells[1])) continue;
    malware.set(cells[1].toLowerCase(), cells[2]);
  }
  return malware;
}

async function getJson(fetchImpl, url, init, timeoutMs) {
  const controller = new AbortController(), timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, { ...init, signal: controller.signal });
    if (response.status === 404) return { missing: true };
    if (!response.ok) throw Error(`HTTP ${response.status}`);
    return { body: init?.text ? await response.text() : await response.json() };
  } finally { clearTimeout(timer); }
}

/** The fix on the release line the installed version is on; the highest fix when that cannot be told. */
function fixedVersion(vuln, name, installed) {
  let best = null, own = null;
  for (const affected of vuln.affected || []) {
    if (affected?.package?.name && affected.package.name.toLowerCase() !== name.toLowerCase()) continue;
    for (const range of affected.ranges || []) {
      let introduced = '0.0.0';
      for (const event of range.events || []) {
        if (event.introduced) introduced = event.introduced === '0' ? '0.0.0' : event.introduced;
        if (!event.fixed || !EXACT.test(event.fixed)) continue;
        if (!best || compareVersions(event.fixed, best) > 0) best = event.fixed;
        if (installed && EXACT.test(installed) && compareVersions(installed, introduced) >= 0 && compareVersions(installed, event.fixed) < 0 && (!own || compareVersions(event.fixed, own) < 0)) own = event.fixed;
      }
    }
  }
  return own || best;
}

export async function checkAgentTools(options = {}) {
  const home = resolve(options.home || os.homedir());
  const context = { home, roots: [...new Set((options.roots || []).map(root => resolve(root)))], platform: options.platform || process.platform, env: options.env || process.env, execPath: options.execPath || process.execPath, systemRoots: options.systemRoots };
  const fetchImpl = options.fetchImpl || fetch, timeoutMs = options.requestTimeoutMs || 10000;
  const deadline = Date.now() + (options.timeoutMs || 90000), maxLookups = options.maxLookups || 250;
  const coverage = { tools: 0, mcpConfigs: [], mcpServers: 0, mcpPackages: 0, extensions: 0, lookups: 0, unchecked: [], notes: [], issues: [] };
  const findings = [];
  const add = (ruleId, severity, path, message, action) => findings.push({ ruleId, severity, path, message, action });

  const tools = installedTools(context, coverage), launches = mcpServers(context, coverage), extensions = installedExtensions(home, coverage);
  coverage.tools = tools.length; coverage.mcpPackages = launches.length; coverage.extensions = extensions.length;

  const cache = new Map();
  const lookup = (key, run) => {
    if (!cache.has(key)) cache.set(key, (async () => {
      if (coverage.lookups >= maxLookups || Date.now() >= deadline) throw Error('lookup budget used up');
      coverage.lookups++;
      return run();
    })());
    return cache.get(key);
  };
  const latest = ({ ecosystem, name }) => lookup(`latest ${ecosystem} ${name}`, async () => {
    const url = ecosystem === 'npm' ? `https://registry.npmjs.org/${name.replace('/', '%2F')}/latest` : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
    const result = await getJson(fetchImpl, url, {}, timeoutMs);
    if (result.missing) return null;
    const version = ecosystem === 'npm' ? result.body?.version : result.body?.info?.version;
    if (typeof version !== 'string' || !version) throw Error('no version in the registry answer');
    return version;
  });
  const advisories = ({ ecosystem, name, version }) => lookup(`osv ${ecosystem} ${name} ${version}`, async () => {
    const vulns = [];
    let page;
    for (let pages = 0; ; pages++) {
      if (pages >= 10) throw Error('too many advisory pages');
      const result = await getJson(fetchImpl, OSV, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ package: { name, ecosystem }, version, ...(page ? { page_token: page } : {}) }) }, timeoutMs);
      if (result.missing || !result.body || typeof result.body !== 'object' || (result.body.vulns !== undefined && !Array.isArray(result.body.vulns))) throw Error('unexpected advisory answer');
      vulns.push(...(result.body.vulns || []));
      page = result.body.next_page_token;
      if (!page) break;
    }
    return vulns.map(vuln => ({ id: String(vuln?.id || ''), fixed: fixedVersion(vuln || {}, name, version) }));
  });

  for (const tool of tools) {
    try {
      const vulns = await advisories(tool);
      const malicious = vulns.filter(v => v.id.startsWith('MAL-')), fixable = vulns.filter(v => v.fixed && !v.id.startsWith('MAL-'));
      if (malicious.length) add('GD-TOOL-MALICIOUS', 'high', tool.path, `${tool.label} ${tool.version} is listed as a malicious release (${malicious.map(v => v.id).join(', ')}).`, 'Remove this version, install the current one from the publisher, and replace keys and tokens stored on this computer.');
      if (fixable.length) {
        const target = fixable.map(v => v.fixed).sort(compareVersions).pop();
        add('GD-TOOL-UPDATE', 'medium', tool.path, `${tool.label} ${tool.version} is missing ${fixable.length} published security fix(es). Version ${target} or later has them.`, `Update ${tool.label}. Nothing suggests this computer was attacked; this is an update notice.`);
      }
    } catch (error) { coverage.issues.push(`Could not check ${tool.label} ${tool.version} for security fixes (${error.message}).`); }
  }

  const seen = new Set(), registries = privateRegistries(home);
  for (const launch of launches) {
    const where = `${launch.config} (server "${launch.server}")`;
    // A package npm is set to fetch from a private registry is not looked up in public lists: its name stays on this computer.
    if (launch.ecosystem === 'npm' && (registries.all || registries.scopes.has(launch.name.split('/')[0]))) { coverage.notes.push(`"${launch.name}" (server "${launch.server}") comes from a private registry in your npm settings, so it was not looked up.`); continue; }
    try {
      let version = launch.version;
      if (!version) {
        version = await latest(launch);
        if (version === null) {
          if (launch.name.startsWith('@')) coverage.notes.push(`"${launch.name}" (server "${launch.server}") is not in the public npm registry. It is probably a private package, so it was not checked.`);
          else add('GD-MCP-PACKAGE-MISSING', 'medium', where, `This MCP server starts the ${launch.ecosystem} package "${launch.name}", which is not in the public registry. If it comes from a private registry, ignore this. If not, the name may be a typo that someone else could register.`, 'Check the name, or remove the server if you do not use it.');
          continue;
        }
      }
      const vulns = await advisories({ ...launch, version });
      const key = `${launch.name}@${version} ${launch.config} ${launch.server}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const malicious = vulns.filter(v => v.id.startsWith('MAL-')), fixable = vulns.filter(v => v.fixed && !v.id.startsWith('MAL-'));
      const running = launch.version ? `${launch.name} ${version}` : `${launch.name} (today that means version ${version})`;
      if (malicious.length) add('GD-MCP-MALICIOUS-PACKAGE', 'high', where, `This MCP server starts ${running}, which is listed as a malicious release (${malicious.map(v => v.id).join(', ')}). It runs with your access every time the agent starts it.`, 'Remove this server from the file, then replace passwords, keys and tokens from a clean device.');
      else if (fixable.length) add('GD-MCP-UPDATE', 'medium', where, `This MCP server starts ${running}, which is missing ${fixable.length} published security fix(es). Version ${fixable.map(v => v.fixed).sort(compareVersions).pop()} or later has them.`, launch.version || launch.installed ? 'Update the version this server uses.' : 'The publisher has not released a fixed version as the latest yet. Check their page before relying on this server.');
    } catch (error) { coverage.issues.push(`Could not check the package "${launch.name}" started by ${where} (${error.message}).`); }
  }

  if (extensions.length) {
    try {
      const removed = await lookup('removed extensions', async () => parseRemovedExtensions((await getJson(fetchImpl, REMOVED_EXTENSIONS, { text: true }, timeoutMs)).body));
      if (removed.size < 50) throw Error('the list looks incomplete');
      for (const extension of extensions) {
        const date = removed.get(extension.id);
        if (!date) continue;
        const removedAt = Date.parse(date.replace(/^(\d+)\/(\d+)\/(\d+)$/, (all, month, day, year) => `${year}-${month.padStart(2, '0')}-${day.padStart(2, '0')}`));
        const after = extension.installed && Number.isFinite(removedAt) && extension.installed > removedAt + 2 * 86400000;
        if (extension.microsoft && after) add('GD-EXTENSION-REMOVED-NAME', 'medium', extension.path, `The ${extension.editor} extension "${extension.id}" was removed from the VS Code Marketplace as malware on ${date}, but this copy was installed after that. The Marketplace does not hand out removed extensions, so it may have been cleaned up and allowed back.`, 'Check the extension\'s page in the editor. Uninstall it if the page is gone or you cannot tell.');
        else if (extension.microsoft) add('GD-EXTENSION-MALWARE', 'high', extension.path, `The ${extension.editor} extension "${extension.id}" was removed from the VS Code Marketplace as malware on ${date}, and it is still installed here.`, 'Uninstall this extension from the editor, then replace passwords, keys and tokens from a clean device.');
        else add('GD-EXTENSION-REMOVED-NAME', 'medium', extension.path, `The ${extension.editor} extension "${extension.id}" has the same name as one Microsoft removed from the VS Code Marketplace as malware on ${date}. ${extension.editor} uses a different store, so this may be a different publisher.`, 'Check who published it in the editor\'s extension panel. Uninstall it if you cannot tell.');
      }
    } catch (error) { coverage.issues.push(`Could not get the list of extensions removed as malware (${error.message}), so ${extensions.length} installed extension(s) were not checked.`); }
  }

  if (coverage.unchecked.length) coverage.issues.push(`${coverage.unchecked.length} MCP server(s) start a package that could not be worked out, so they were not checked: ${coverage.unchecked.slice(0, 5).join(' ')}`);
  const order = { high: 0, medium: 1 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.path.localeCompare(b.path));
  const highCount = findings.filter(f => f.severity === 'high').length;
  return {
    schemaVersion: 1, taskClass: 'agent_tools', ruleset: AGENT_TOOLS_RULESET, checkedAt: new Date().toISOString(),
    status: highCount ? 'found' : coverage.issues.length ? 'incomplete' : findings.length ? 'review' : 'clear',
    exitCode: highCount ? 1 : coverage.issues.length ? 2 : 0, highCount, findings, coverage, issues: coverage.issues,
    limits: 'This looks up published advisories and removal lists. It does not read what a package or extension does, cannot see servers started from a web address, and does not check the Cursor or Windsurf apps themselves. A clean result is a good sign and not a guarantee.',
    sources: ['https://osv.dev', 'https://github.com/ossf/malicious-packages', 'https://github.com/microsoft/vsmarketplace/blob/main/RemovedPackages.md']
  };
}

export function renderAgentToolsText(report) {
  const c = report.coverage, lines = ['MyOS Guard Dog: agent tool check (updates, MCP servers, editor extensions)', ''];
  lines.push(`Checked ${c.tools} installed agent tool(s), ${c.mcpPackages} package(s) started by ${c.mcpServers} MCP server(s) in ${c.mcpConfigs.length} settings file(s), and ${c.extensions} editor extension(s).`, '');
  if (report.status === 'clear') lines.push('RESULT: nothing known to be malicious, and no missing security fixes.');
  else if (report.status === 'found') lines.push(`RESULT: FOUND. ${report.highCount} item(s) listed as malicious.`);
  else if (report.status === 'review') lines.push('RESULT: nothing malicious. Some updates are worth doing.');
  else lines.push('RESULT: INCOMPLETE. Some lookups failed, so this is not an all-clear.');
  for (const finding of report.findings) lines.push('', `[${finding.severity === 'high' ? 'HIGH' : /UPDATE$/.test(finding.ruleId) ? 'UPDATE' : 'CHECK'}] ${finding.message}`, `  Where: ${finding.path}`, `  Do: ${finding.action}`);
  if (report.issues.length) lines.push('', 'Not checked:', ...report.issues.map(issue => '  - ' + issue));
  if (c.notes.length) lines.push('', 'Good to know:', ...[...new Set(c.notes)].map(note => '  - ' + note));
  lines.push('', report.limits);
  return lines.join('\n');
}

export async function agentToolsCommand(args = []) {
  const roots = [];
  let json = false;
  for (const arg of args) {
    if (arg === '--json') json = true;
    else if (arg.startsWith('--')) throw Error('Unknown tools option: ' + arg);
    else roots.push(arg);
  }
  const cwd = process.cwd();
  if (!roots.length && resolve(cwd) !== resolve(os.homedir()) && cwd !== sep) roots.push(cwd);
  const report = await checkAgentTools({ roots });
  console.log(json ? JSON.stringify(report, null, 2) : renderAgentToolsText(report));
  return report.exitCode;
}
