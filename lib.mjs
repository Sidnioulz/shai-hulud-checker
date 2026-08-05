// shai-hulud-checker — scan yarn / npm / pnpm lockfiles for compromised
// packages published as part of the Shai-Hulud npm supply-chain attack.
//
// All exports are pure functions. The CLI wrapper lives in cli.mjs.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, basename, resolve, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

// ---------- compromised package list (CSV-backed) ----------
//
// The list of compromised packages is NOT hardcoded here — each attack wave
// lives in its own CSV file named after the date it landed (YYYY-MM-DD.csv),
// shipped alongside this module. Adding a new wave is just dropping in a new
// dated CSV; no code changes. Each CSV has two columns:
//
//   Package,Malicious Versions
//   @scope/name,"1.0.1, 1.0.2, 1.0.3"
//   some-pkg,2.3.4
//
// By default the checker loads the most recent wave. Pick another with the
// CLI's `--date YYYY-MM-DD`, or point at an arbitrary file with `--list`.

// Directory that holds the bundled dated CSVs, resolved next to this module so
// it keeps working regardless of the caller's cwd.
export const LIST_DIR = fileURLToPath(new URL('./', import.meta.url));

const DATE_CSV_RE = /^(\d{4}-\d{2}-\d{2})\.csv$/;

// Every attack-wave date that has a bundled CSV, sorted ascending. ISO dates
// sort lexically, so plain string sort is chronological.
export function listAvailableDates(dir = LIST_DIR) {
  return readdirSync(dir)
    .map((f) => {
      const m = f.match(DATE_CSV_RE);
      return m ? m[1] : null;
    })
    .filter(Boolean)
    .sort();
}

// The most recent wave's date, or null if no dated CSVs are present.
export function latestDate(dir = LIST_DIR) {
  const dates = listAvailableDates(dir);
  return dates.length ? dates[dates.length - 1] : null;
}

// Absolute path to the CSV for a given wave date.
export function listPathForDate(date, dir = LIST_DIR) {
  return join(dir, `${date}.csv`);
}

// Absolute path to the bundled default list (the most recent wave).
export const DEFAULT_LIST_PATH = listPathForDate(latestDate());

// Parse a minimal RFC 4180-style CSV into rows of string fields. Handles
// double-quoted fields (needed for the comma-separated version lists) and
// escaped `""` quotes.
export function parseCsvRows(text) {
  const rows = [];
  let field = '';
  let row = [];
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += c;
      }
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (c !== '\r') {
      field += c;
    }
  }
  if (field.length || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

// Turn the CSV text into the [name, [version, ...]] list shape. The header row
// (`Package,...`) and blank lines are skipped.
export function parseCompromisedCsv(text) {
  const out = [];
  const rows = parseCsvRows(text);
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    if (row.length < 2) continue;
    const name = row[0].trim();
    if (!name) continue;
    if (i === 0 && /^package$/i.test(name)) continue; // header
    const versions = row[1]
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean);
    if (!versions.length) continue;
    out.push([name, versions]);
  }
  return out;
}

// Read + parse a compromised-package CSV from disk.
export function loadCompromisedList(csvPath = DEFAULT_LIST_PATH) {
  return parseCompromisedCsv(readFileSync(csvPath, 'utf8'));
}

// Build the fast lookup map ({ name -> Set(versions) }) from a list.
export function toCompromisedMap(list) {
  return new Map(list.map(([n, vs]) => [n, new Set(vs)]));
}

// The bundled default list, loaded once at import time. Callers that want a
// different list should use loadCompromisedList() and pass the resulting map
// to scan() via `compromisedMap`.
export const COMPROMISED = loadCompromisedList();
export const COMPROMISED_MAP = toCompromisedMap(COMPROMISED);

// ---------- yarn.lock parsers (classic v1 + Berry v6+) ----------

export function parseYarnLock(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  let currentKey = null;
  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    if (/^[^\s]/.test(line) && line.trimEnd().endsWith(':')) {
      const key = line.trimEnd().slice(0, -1);
      // Skip Berry's `__metadata:` block, which also has a `version:` field.
      currentKey = key === '__metadata' ? null : key;
      continue;
    }
    if (currentKey && /^\s+version[\s:]/.test(line)) {
      const m = line.match(/version\s*:?\s*"?([^"\s]+)"?/);
      if (m) {
        const names = new Set();
        for (const spec of splitSpecs(currentKey)) {
          const name = extractNameFromSpec(spec);
          if (name) names.add(name);
        }
        for (const name of names) out.push({ name, version: m[1] });
        currentKey = null;
      }
    }
  }
  return out;
}

export function splitSpecs(key) {
  // Top-level keys come in two shapes:
  //   classic: "a@^1", "b@^2"             — each spec individually quoted
  //   berry:   "a@npm:^1, b@npm:^2"       — the whole multi-spec wrapped once
  // Both safely split on `, ` (semver ranges don't use that delimiter), and
  // then we strip any surrounding quotes left on each part.
  return key
    .split(', ')
    .map((p) => p.trim().replace(/^"/, '').replace(/"$/, '').trim())
    .filter(Boolean);
}

export function extractNameFromSpec(spec) {
  // Strip any stray surrounding quotes (splitSpecs already drops them, but be safe).
  let s = spec.replace(/^"|"$/g, '');
  // Scoped packages start with '@' and have a second '@' before the version spec.
  if (s.startsWith('@')) {
    const at = s.indexOf('@', 1);
    return at === -1 ? s : s.slice(0, at);
  }
  const at = s.indexOf('@');
  return at === -1 ? s : s.slice(0, at);
}

// ---------- package-lock.json parser (npm v1, v2, v3) ----------

export function parseNpmLock(text) {
  const out = [];
  const json = JSON.parse(text);
  // lockfileVersion 2+ — `packages` map keyed by node_modules path.
  if (json.packages && typeof json.packages === 'object') {
    for (const [path, info] of Object.entries(json.packages)) {
      if (!path) continue; // root entry
      const idx = path.lastIndexOf('node_modules/');
      if (idx === -1) continue;
      const name = path.slice(idx + 'node_modules/'.length);
      if (info && info.version) out.push({ name, version: info.version });
    }
  }
  // lockfileVersion 1 — recursive `dependencies` tree.
  if (json.dependencies && typeof json.dependencies === 'object') {
    const walk = (deps) => {
      for (const [name, info] of Object.entries(deps)) {
        if (info && info.version) out.push({ name, version: info.version });
        if (info && info.dependencies) walk(info.dependencies);
      }
    };
    walk(json.dependencies);
  }
  return out;
}

// ---------- pnpm-lock.yaml parser (v5, v6, v9) ----------

export function parsePnpmLock(text) {
  // pnpm-lock.yaml has a `packages:` section. Keys come in several shapes:
  //   v5:    /@scope/name/1.2.3   or  /name/1.2.3
  //   v6:    /@scope/name@1.2.3   or  /name@1.2.3
  //   v9:    '@scope/name@1.2.3': (no slash, may be quoted)
  // Peer-dep suffix `(react@18)` may appear and must be trimmed.
  const out = [];
  const lines = text.split(/\r?\n/);
  let inPackages = false;
  for (const line of lines) {
    // Top-level key like `packages:` or `dependencies:`.
    if (/^[A-Za-z_-]+:\s*$/.test(line)) {
      inPackages = line.trim() === 'packages:';
      continue;
    }
    if (!inPackages) continue;
    const m = line.match(/^ {2}(['"]?)([^'"\s].*?)\1:\s*$/);
    if (!m) continue;
    const parsed = parsePnpmKey(m[2]);
    if (parsed) out.push(parsed);
  }
  return out;
}

export function parsePnpmKey(key) {
  let s = key.startsWith('/') ? key.slice(1) : key;
  const paren = s.indexOf('(');
  if (paren !== -1) s = s.slice(0, paren);
  let name, version;
  if (s.startsWith('@')) {
    // @scope/name<sep>version — find sep after the slash that follows @scope
    const slash = s.indexOf('/');
    if (slash === -1) return null;
    const rest = s.slice(slash + 1); // "name<sep>version"
    const sep = firstSep(rest);
    if (sep === -1) return null;
    name = s.slice(0, slash + 1 + sep);
    version = rest.slice(sep + 1);
  } else {
    const sep = firstSep(s);
    if (sep === -1) return null;
    name = s.slice(0, sep);
    version = s.slice(sep + 1);
  }
  if (!name || !version) return null;
  return { name, version };
}

function firstSep(s) {
  const a = s.indexOf('@');
  const b = s.indexOf('/');
  if (a === -1) return b;
  if (b === -1) return a;
  return Math.min(a, b);
}

// ---------- lockfile dispatch + discovery ----------

const LOCK_NAMES = new Set(['yarn.lock', 'package-lock.json', 'pnpm-lock.yaml']);
const SKIP_DIRS = new Set(['node_modules', '.git', '.yarn', '.pnpm-store', 'fixtures']);

export function parseLockfile(path) {
  const text = readFileSync(path, 'utf8');
  const base = basename(path);
  if (base === 'yarn.lock') return parseYarnLock(text);
  if (base === 'package-lock.json') return parseNpmLock(text);
  if (base === 'pnpm-lock.yaml') return parsePnpmLock(text);
  throw new Error(`unknown lockfile type: ${base}`);
}

export function findLockfiles(root) {
  const out = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(join(dir, e.name));
      } else if (LOCK_NAMES.has(e.name)) {
        out.push(join(dir, e.name));
      }
    }
  };
  walk(root);
  return out;
}

// ---------- top-level scan ----------

// Returns { hits, presence, scanned } where:
//   hits     — resolved version matches a compromised release
//   presence — package name is on the list but at a different version
//   scanned  — array of lockfile paths that were processed
export function scan(
  lockfilePaths,
  { cwd = process.cwd(), compromisedMap = COMPROMISED_MAP } = {}
) {
  const hits = [];
  const presence = [];
  const scanned = [];
  for (const lockfilePath of lockfilePaths) {
    const abs = resolve(lockfilePath);
    try {
      statSync(abs);
    } catch {
      continue;
    }
    let entries;
    try {
      entries = parseLockfile(abs);
    } catch {
      continue;
    }
    scanned.push(abs);
    const seen = new Set();
    for (const { name, version } of entries) {
      const bad = compromisedMap.get(name);
      if (!bad) continue;
      const dedupeKey = `${name}@${version}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const record = {
        lockfile: relative(cwd, abs) || abs,
        name,
        version,
        compromisedVersions: [...bad],
      };
      if (bad.has(version)) hits.push(record);
      else presence.push(record);
    }
  }
  return { hits, presence, scanned };
}
