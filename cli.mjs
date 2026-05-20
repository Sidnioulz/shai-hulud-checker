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

import { COMPROMISED_MAP, findLockfiles, scan } from './lib.mjs';

const args = process.argv.slice(2);
const lockfiles = [];
for (const a of args) {
  if (a === '-h' || a === '--help') {
    console.log('Usage: shai-hulud-check [lockfile ...]');
    process.exit(0);
  }
  lockfiles.push(a);
}

const targets = lockfiles.length ? lockfiles : findLockfiles(process.cwd());
if (targets.length === 0) {
  console.error('error: no lockfiles provided and none found under cwd');
  process.exit(3);
}

const { hits, presence, scanned } = scan(targets);

function printGroup(title, records) {
  if (!records.length) return;
  console.log(`\n${title}`);
  for (const r of records) {
    console.log(
      `  ${r.lockfile}: ${r.name}@${r.version}   (compromised: ${r.compromisedVersions.join(', ')})`
    );
  }
}

if (hits.length === 0 && presence.length === 0) {
  console.log(
    `clean: checked ${scanned.length} lockfile(s) against ${COMPROMISED_MAP.size} compromised package(s); no matches.`
  );
  process.exit(0);
}

printGroup('HITS (version matches a compromised release):', hits);
printGroup('PRESENCE (package on the list, but version not flagged):', presence);

console.log(
  `\nsummary: ${hits.length} hit(s), ${presence.length} presence-only match(es) across ${scanned.length} lockfile(s).`
);
process.exit(hits.length > 0 ? 1 : 2);
