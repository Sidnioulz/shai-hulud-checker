#!/usr/bin/env node
// shai-hulud-check — scan yarn / npm / pnpm lockfiles for compromised packages.
//
// Usage:
//   shai-hulud-check [lockfile ...]
//   node cli.mjs [lockfile ...]
//
// With no args, walks the current directory (skipping node_modules / .git /
// .yarn / .pnpm-store) and scans every yarn.lock, package-lock.json, and
// pnpm-lock.yaml it finds.
//
// Exit codes:
//   0 — clean
//   1 — at least one HIT (resolved version matches a compromised release)
//   2 — PRESENCE-only matches (package on the list but at a different version)
//   3 — usage / IO error
//
// The compromised-package list is read from a per-wave CSV. By default the most
// recent bundled wave is used; select another with `--date YYYY-MM-DD`, or point
// at an arbitrary CSV with `--list <path>`.

import {
  DEFAULT_LIST_PATH,
  findLockfiles,
  listAvailableDates,
  listPathForDate,
  loadCompromisedList,
  scan,
  toCompromisedMap,
} from './lib.mjs';

const USAGE =
  'Usage: shai-hulud-check [--date YYYY-MM-DD] [--list <packages.csv>] [--hits-only] [lockfile ...]';

function failWithDates(date) {
  const dates = listAvailableDates();
  console.error(`error: no attack list for date '${date}'.`);
  console.error(
    dates.length
      ? `Available dates:\n  ${dates.join('\n  ')}`
      : 'No dated package lists are bundled.'
  );
  process.exit(3);
}

const args = process.argv.slice(2);
const lockfiles = [];
let listPath = DEFAULT_LIST_PATH;
let hitsOnly = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '-h' || a === '--help') {
    console.log(USAGE);
    console.log(`\nAvailable dates:\n  ${listAvailableDates().join('\n  ')}`);
    process.exit(0);
  }
  if (a === '--hits-only' || a === '--no-presence') {
    hitsOnly = true;
    continue;
  }
  let date = null;
  if (a === '--date' || a === '-d') {
    date = args[++i];
    if (!date) {
      console.error('error: --date requires a YYYY-MM-DD value');
      process.exit(3);
    }
  } else if (a.startsWith('--date=')) {
    date = a.slice('--date='.length);
  }
  if (date !== null) {
    if (!listAvailableDates().includes(date)) failWithDates(date);
    listPath = listPathForDate(date);
    continue;
  }
  if (a === '--list' || a === '-l') {
    listPath = args[++i];
    if (!listPath) {
      console.error('error: --list requires a path to a CSV file');
      process.exit(3);
    }
    continue;
  }
  if (a.startsWith('--list=')) {
    listPath = a.slice('--list='.length);
    continue;
  }
  lockfiles.push(a);
}

let compromisedMap;
try {
  compromisedMap = toCompromisedMap(loadCompromisedList(listPath));
} catch (err) {
  console.error(`error: could not read package list '${listPath}': ${err.message}`);
  process.exit(3);
}

const targets = lockfiles.length ? lockfiles : findLockfiles(process.cwd());
if (targets.length === 0) {
  console.error('error: no lockfiles provided and none found under cwd');
  process.exit(3);
}

const { hits, presence, scanned } = scan(targets, { compromisedMap });

// In --hits-only mode, presence-only matches are ignored entirely: not printed,
// not counted, and they don't affect the exit code (presence-only reads as clean).
const shownPresence = hitsOnly ? [] : presence;

function printGroup(title, records) {
  if (!records.length) return;
  console.log(`\n${title}`);
  for (const r of records) {
    console.log(
      `  ${r.lockfile}: ${r.name}@${r.version}   (compromised: ${r.compromisedVersions.join(', ')})`
    );
  }
}

if (hits.length === 0 && shownPresence.length === 0) {
  console.log(
    `clean: checked ${scanned.length} lockfile(s) against ${compromisedMap.size} compromised package(s); no matches.`
  );
  process.exit(0);
}

printGroup('HITS (version matches a compromised release):', hits);
printGroup('PRESENCE (package on the list, but version not flagged):', shownPresence);

console.log(
  hitsOnly
    ? `\nsummary: ${hits.length} hit(s) across ${scanned.length} lockfile(s).`
    : `\nsummary: ${hits.length} hit(s), ${presence.length} presence-only match(es) across ${scanned.length} lockfile(s).`
);
process.exit(hits.length > 0 ? 1 : 2);
