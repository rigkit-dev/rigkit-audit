#!/usr/bin/env node
import { lstatSync, realpathSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

/** @typedef {'critical' | 'high' | 'medium' | 'info'} Severity */
/** @typedef {{id: string, severity: Severity, file: string, message: string, fix: string}} AuditFinding */
/** @typedef {{targetDir: string, score: number, grade: 'A'|'B'|'C'|'D'|'F', findings: AuditFinding[]}} RepoAuditReport */

const secret = /\b(?:sk-[a-zA-Z0-9_-]{20,}|gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|xox[baprs]-[a-zA-Z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b/;
const maxBytes = 1024 * 1024;

/** @param {unknown} value @returns {value is Record<string, unknown>} */
function object(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** @param {unknown} value */
function hasSecret(value) {
  if (typeof value === 'string') return secret.test(value);
  if (Array.isArray(value)) return value.some(hasSecret);
  return object(value) && Object.values(value).some(hasSecret);
}

/** @param {unknown} value */
function isCommandHook(value) {
  return object(value) && value.type === 'command' && typeof value.command === 'string' && value.command.trim() !== '';
}

/** @param {string} targetDir @returns {RepoAuditReport} */
export function auditRepo(targetDir) {
  const root = realpathSync.native(resolve(targetDir));
  if (!statSync(root).isDirectory()) throw new Error('Audit target must be an existing directory.');
  /** @type {AuditFinding[]} */
  const findings = [];
  /** @type {(file: string, id: string, severity: Severity, message: string, fix: string) => void} */
  const add = (file, id, severity, message, fix) => { findings.push({ file, id, severity, message, fix }); };

  /** @param {string} file */
  function readConfig(file) {
    const parts = file.split('/');
    let path = root;
    let stat;
    try {
      for (const part of parts) {
        path = join(path, part);
        stat = lstatSync(path);
        if (stat.isSymbolicLink()) throw new Error('Linked file');
      }
      const rel = relative(root, realpathSync.native(path));
      if (rel === '..' || rel.startsWith('..' + sep) || rel.includes(':') ||
          !stat?.isFile() || stat.nlink !== 1 || stat.size > maxBytes) throw new Error('Unsupported file');
    } catch (error) {
      if (/** @type {NodeJS.ErrnoException} */ (error).code === 'ENOENT') return undefined;
      add(file, 'config.unreadable', 'medium', 'Could not safely read this configuration.', 'Use a readable regular file under 1 MiB inside the target.');
      return null;
    }
    let raw;
    try {
      raw = readFileSync(path, 'utf8');
    } catch {
      add(file, 'config.unreadable', 'medium', 'Could not read this configuration.', 'Check file permissions.');
      return null;
    }
    try {
      const parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
      if (object(parsed)) return parsed;
    } catch {
      // Keep parser details private because they may include source text.
    }
    add(file, 'config.invalid-json', 'high', 'Expected a JSON configuration object.', 'Repair the JSON and rerun the audit.');
    return null;
  }

  const shared = '.claude/settings.json';
  const settings = readConfig(shared);
  if (settings === undefined) {
    add(shared, 'claude.no-shared-settings', 'medium', 'No shared Claude settings file found.', 'Add project PreToolUse settings if this repository uses Claude Code.');
  } else if (settings) {
    const groups = object(settings.hooks) ? settings.hooks.PreToolUse : undefined;
    /** @param {unknown} group */
    const hasCommand = group => object(group) && Array.isArray(group.hooks) && group.hooks.some(isCommandHook);
    const preTool = Array.isArray(groups) && groups.some(hasCommand);
    const permissions = object(settings.permissions) ? settings.permissions : {};
    if (!preTool) add(shared, 'claude.no-pretool-hook', 'high', 'No PreToolUse command hook found.', 'Configure and verify a local policy hook.');
    const shellCovered = Array.isArray(groups) && groups.some(group => hasCommand(group) &&
      (group.matcher === undefined || ['', '*', '.*'].includes(group.matcher) ||
        (typeof group.matcher === 'string' && group.matcher.split('|').includes('Bash'))));
    if (!shellCovered && Array.isArray(permissions.deny) &&
        permissions.deny.some(rule => typeof rule === 'string' && /^Read\([^)]*\.env/i.test(rule))) {
      add(shared, 'claude.env-bash-bypass', 'critical', 'A .env Read denial has no recognized Bash hook coverage.', 'Check Bash permissions and verify shell guardrails separately.');
    }
    if (permissions.defaultMode === 'bypassPermissions') {
      add(shared, 'claude.bypass-permissions', 'critical', 'Shared settings select permission bypass mode.', 'Use a permission mode appropriate to your workload.');
    }
  }

  const local = '.claude/settings.local.json';
  const localSettings = readConfig(local);
  if (object(localSettings?.permissions) && localSettings.permissions.defaultMode === 'bypassPermissions') {
    add(local, 'claude.local-bypass', 'high', 'Local settings select permission bypass mode.', 'Review local permission mode.');
  }

  for (const file of ['.mcp.json', 'mcp.json', '.cursor/mcp.json']) {
    const config = readConfig(file);
    if (!config) continue;
    if (hasSecret(config)) add(file, 'mcp.hardcoded-secret', 'critical', 'A value resembles a hardcoded token.', 'Inject credentials through the environment or a secret manager.');
    const servers = object(config.mcpServers) ? Object.values(config.mcpServers) : [];
    if (servers.some(server => {
      if (!object(server) || typeof server.command !== 'string' || !/(^|[\\/])npx(?:\.cmd|\.exe)?$/i.test(server.command)) return false;
      const args = Array.isArray(server.args) ? server.args : [];
      if (!args.includes('-y') && !args.includes('--yes')) return false;
      const leading = args.filter(arg => arg !== '-y' && arg !== '--yes');
      const spec = leading[0] === '-p' || leading[0] === '--package' ? leading[1] : leading[0];
      return typeof spec !== 'string' || !/^(?:@[\w.-]+\/)?[\w.-]+@\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(spec);
    })) add(file, 'mcp.unpinned-npx', 'medium', 'An npx auto-install lacks a recognized exact package version.', 'Pin each auto-installed package to an exact version.');
  }

  const points = { critical: 30, high: 20, medium: 10, info: 2 };
  const score = Math.max(0, 100 - findings.reduce((sum, finding) => sum + points[finding.severity], 0));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { targetDir: root, score, grade, findings };
}

/** @param {string[]} args */
export function runAudit(args) {
  const usage = 'Usage: rigkit-audit [--json] [directory]';
  if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) {
    console.log(usage);
    return 0;
  }
  const paths = args.filter(arg => arg !== '--json');
  if (paths.length > 1 || paths.some(arg => arg.startsWith('-')) || args.length - paths.length > 1) {
    console.error(usage);
    return 2;
  }
  try {
    const report = auditRepo(paths[0] ?? process.cwd());
    if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
    else {
      console.log('rigkit-audit - ' + report.targetDir);
      console.log('Score: ' + report.score + '/100  Grade: ' + report.grade + '  (' + report.findings.length + ' findings)');
      for (const finding of report.findings) {
        console.log('  [' + finding.severity.toUpperCase() + '] ' + finding.id + ' (' + finding.file + ')');
        console.log('    ' + finding.message + '\n    Fix: ' + finding.fix);
      }
    }
    return 0;
  } catch {
    console.error('rigkit-audit: unable to audit target directory.');
    return 2;
  }
}

/** @param {string} url */
export function isMain(url) {
  if (!process.argv[1]) return false;
  try {
    return url === pathToFileURL(realpathSync.native(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (isMain(import.meta.url)) process.exitCode = runAudit(process.argv.slice(2));

