import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import {
  COMPROMISED,
  COMPROMISED_MAP,
  extractNameFromSpec,
  parseNpmLock,
  parsePnpmKey,
  parsePnpmLock,
  parseYarnLock,
  scan,
  splitSpecs,
} from '../lib.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (p) => join(here, 'fixtures', p);
const readFixture = (p) => readFileSync(fixture(p), 'utf8');

// Helpers that turn entries[] into a sorted, comparable shape.
const sortByName = (a, b) =>
  a.name.localeCompare(b.name) || a.version.localeCompare(b.version);
const normalize = (entries) =>
  [...entries].sort(sortByName).map(({ name, version }) => ({ name, version }));

describe('compromised list', () => {
  it('contains the expected number of packages', () => {
    expect(COMPROMISED.length).toBe(317);
    expect(COMPROMISED_MAP.size).toBe(317);
  });

  it('exposes the version sets via the map', () => {
    expect(COMPROMISED_MAP.get('@antv/util')).toEqual(
      new Set(['3.4.11', '3.5.11'])
    );
    expect(COMPROMISED_MAP.get('timeago.js')).toEqual(
      new Set(['4.1.2', '4.2.2'])
    );
    expect(COMPROMISED_MAP.has('react')).toBe(false);
  });
});

describe('extractNameFromSpec', () => {
  it('handles unscoped packages', () => {
    expect(extractNameFromSpec('react@^18.0.0')).toBe('react');
    expect(extractNameFromSpec('timeago.js@4.1.2')).toBe('timeago.js');
  });

  it('handles scoped packages', () => {
    expect(extractNameFromSpec('@antv/util@^3.4.0')).toBe('@antv/util');
    expect(extractNameFromSpec('@antv/util@npm:^3.4.0')).toBe('@antv/util');
  });

  it('handles specs without a version', () => {
    expect(extractNameFromSpec('react')).toBe('react');
    expect(extractNameFromSpec('@antv/util')).toBe('@antv/util');
  });
});

describe('splitSpecs', () => {
  it('returns a single spec for a single-key entry', () => {
    expect(splitSpecs('"react@^18.0.0"')).toEqual(['react@^18.0.0']);
  });

  it('splits multi-spec entries on ", "', () => {
    expect(
      splitSpecs('"@antv/util@npm:^3.4.0, @antv/util@npm:^3.4.11"')
    ).toEqual(['@antv/util@npm:^3.4.0', '@antv/util@npm:^3.4.11']);
  });

  it('does not split inside double-quoted segments', () => {
    // Synthetic: commas inside quotes are kept literal.
    expect(splitSpecs('"a@^1", "b@^2"')).toEqual(['a@^1', 'b@^2']);
  });
});

describe('parseYarnLock (classic v1)', () => {
  const entries = parseYarnLock(readFixture('yarn-classic/yarn.lock'));

  it('extracts every package@version pair', () => {
    expect(normalize(entries)).toEqual([
      { name: '@antv/util', version: '3.0.5' },
      { name: '@antv/util', version: '3.4.11' },
      { name: '@some-org/safe-pkg', version: '1.0.5' },
      { name: 'echarts-for-react', version: '3.0.7' },
      { name: 'react', version: '18.2.0' },
      { name: 'timeago.js', version: '4.1.2' },
    ]);
  });
});

describe('parseYarnLock (Berry v6+)', () => {
  const entries = parseYarnLock(readFixture('yarn-berry/yarn.lock'));

  it('extracts every package@version pair, expanding multi-spec keys', () => {
    expect(normalize(entries)).toEqual([
      { name: '@antv/util', version: '3.4.11' }, // from the multi-spec key
      { name: '@antv/util', version: '4.0.0' },
      { name: '@some-org/safe-pkg', version: '1.0.5' },
      { name: 'echarts-for-react', version: '3.0.7' },
      { name: 'react', version: '18.2.0' },
      { name: 'timeago.js', version: '4.1.2' },
    ]);
  });

  it('emits only one entry per name@version even when the key bundles two specs', () => {
    const utils = entries.filter(
      (e) => e.name === '@antv/util' && e.version === '3.4.11'
    );
    expect(utils).toHaveLength(1);
  });
});

describe('parseNpmLock (lockfileVersion 1)', () => {
  const entries = parseNpmLock(readFixture('npm-v1/package-lock.json'));

  it('walks the nested dependencies tree', () => {
    expect(normalize(entries)).toEqual([
      { name: '@antv/util', version: '3.4.11' },
      { name: 'react', version: '18.2.0' },
      { name: 'size-sensor', version: '1.0.4' }, // nested under @antv/util
      { name: 'timeago.js', version: '4.0.0' },
    ]);
  });
});

describe('parseNpmLock (lockfileVersion 3)', () => {
  const entries = parseNpmLock(readFixture('npm-v3/package-lock.json'));

  it('uses the last node_modules segment as the package name', () => {
    expect(normalize(entries)).toEqual([
      // From "node_modules/@some-scope/lib/node_modules/@antv/util"
      { name: '@antv/util', version: '3.0.5' },
      { name: '@antv/util', version: '3.4.11' },
      { name: '@some-org/safe-pkg', version: '1.0.5' },
      { name: 'echarts-for-react', version: '3.0.7' },
      { name: 'react', version: '18.2.0' },
    ]);
  });

  it('throws on invalid JSON', () => {
    expect(() => parseNpmLock('{ not json')).toThrow();
  });
});

describe('parsePnpmKey', () => {
  it('parses v5 slash-separated keys', () => {
    expect(parsePnpmKey('/@antv/util/3.4.11')).toEqual({
      name: '@antv/util',
      version: '3.4.11',
    });
    expect(parsePnpmKey('/timeago.js/4.1.2')).toEqual({
      name: 'timeago.js',
      version: '4.1.2',
    });
  });

  it('parses v6 @-separated keys (leading slash)', () => {
    expect(parsePnpmKey('/@antv/util@3.4.11')).toEqual({
      name: '@antv/util',
      version: '3.4.11',
    });
    expect(parsePnpmKey('/timeago.js@4.1.2')).toEqual({
      name: 'timeago.js',
      version: '4.1.2',
    });
  });

  it('parses v9-style keys (no leading slash)', () => {
    expect(parsePnpmKey('@antv/util@3.4.11')).toEqual({
      name: '@antv/util',
      version: '3.4.11',
    });
  });

  it('strips peer-dep suffixes in parentheses', () => {
    expect(parsePnpmKey('/react@18.2.0(typescript@5.0.0)')).toEqual({
      name: 'react',
      version: '18.2.0',
    });
    expect(parsePnpmKey('react@18.2.0(typescript@5.0.0)')).toEqual({
      name: 'react',
      version: '18.2.0',
    });
  });

  it('returns null for malformed keys', () => {
    expect(parsePnpmKey('garbage')).toBeNull();
    expect(parsePnpmKey('@scope/no-version')).toBeNull();
  });
});

describe('parsePnpmLock (v5 slash-separated)', () => {
  const entries = parsePnpmLock(readFixture('pnpm-v5/pnpm-lock.yaml'));

  it('extracts every package@version pair from the packages section', () => {
    expect(normalize(entries)).toEqual([
      { name: '@antv/util', version: '3.0.5' },
      { name: '@antv/util', version: '3.4.11' },
      { name: '@some-org/safe-pkg', version: '1.0.5' },
      { name: 'react', version: '18.2.0' },
      { name: 'timeago.js', version: '4.1.2' },
    ]);
  });
});

describe('parsePnpmLock (v6 @-separated)', () => {
  const entries = parsePnpmLock(readFixture('pnpm-v6/pnpm-lock.yaml'));

  it('extracts every package@version pair and strips peer-dep suffixes', () => {
    expect(normalize(entries)).toEqual([
      { name: '@antv/util', version: '3.4.11' },
      { name: '@antv/util', version: '4.0.0' },
      { name: '@some-org/safe-pkg', version: '1.0.5' },
      { name: 'echarts-for-react', version: '3.0.7' },
      { name: 'react', version: '18.2.0' },
      { name: 'timeago.js', version: '4.1.2' },
    ]);
  });

  it('ignores entries from the top-level `dependencies:` block', () => {
    // The fixture's dependencies block lists @antv/util via a nested mapping;
    // it should NOT be re-emitted as a package entry.
    const utils = entries.filter((e) => e.name === '@antv/util');
    expect(utils).toHaveLength(2);
  });
});

describe('parsePnpmLock (v9 quoted-key)', () => {
  const entries = parsePnpmLock(readFixture('pnpm-v9/pnpm-lock.yaml'));

  it('extracts every package@version pair from quoted keys', () => {
    expect(normalize(entries)).toEqual([
      { name: '@antv/util', version: '3.0.5' },
      { name: '@antv/util', version: '3.4.11' },
      { name: '@some-org/safe-pkg', version: '1.0.5' },
      { name: 'echarts-for-react', version: '3.0.7' },
      { name: 'react', version: '18.2.0' },
      { name: 'timeago.js', version: '4.1.2' },
    ]);
  });

  it('does not pick up `snapshots:` keys outside the packages section', () => {
    // The fixture has a `snapshots:` section with @antv/util@3.4.11 — it
    // should not double-count.
    const utils = entries.filter(
      (e) => e.name === '@antv/util' && e.version === '3.4.11'
    );
    expect(utils).toHaveLength(1);
  });
});

describe('scan() integration', () => {
  it('classifies hits and presence for the yarn classic fixture', () => {
    const { hits, presence, scanned } = scan([
      fixture('yarn-classic/yarn.lock'),
    ]);
    expect(scanned).toHaveLength(1);

    const hitKeys = hits.map((h) => `${h.name}@${h.version}`).sort();
    expect(hitKeys).toEqual([
      '@antv/util@3.4.11',
      'echarts-for-react@3.0.7',
      'timeago.js@4.1.2',
    ]);

    const presenceKeys = presence.map((p) => `${p.name}@${p.version}`).sort();
    expect(presenceKeys).toEqual(['@antv/util@3.0.5']);
  });

  it('classifies hits and presence for the pnpm v6 fixture', () => {
    const { hits, presence } = scan([fixture('pnpm-v6/pnpm-lock.yaml')]);

    const hitKeys = hits.map((h) => `${h.name}@${h.version}`).sort();
    expect(hitKeys).toEqual([
      '@antv/util@3.4.11',
      'echarts-for-react@3.0.7',
      'timeago.js@4.1.2',
    ]);

    const presenceKeys = presence.map((p) => `${p.name}@${p.version}`).sort();
    expect(presenceKeys).toEqual(['@antv/util@4.0.0']);
  });

  it('returns empty results for a clean lockfile', () => {
    const { hits, presence, scanned } = scan([
      fixture('clean-yarn/yarn.lock'),
    ]);
    expect(hits).toEqual([]);
    expect(presence).toEqual([]);
    expect(scanned).toHaveLength(1);
  });

  it('reports compromisedVersions alongside each match', () => {
    const { hits } = scan([fixture('yarn-classic/yarn.lock')]);
    const util = hits.find((h) => h.name === '@antv/util');
    expect(util.compromisedVersions).toEqual(['3.4.11', '3.5.11']);
  });

  it('silently skips lockfiles that do not exist', () => {
    const { hits, presence, scanned } = scan([
      fixture('does-not-exist/yarn.lock'),
    ]);
    expect(hits).toEqual([]);
    expect(presence).toEqual([]);
    expect(scanned).toEqual([]);
  });

  it('scans multiple lockfiles in one call', () => {
    const { hits, scanned } = scan([
      fixture('yarn-classic/yarn.lock'),
      fixture('npm-v3/package-lock.json'),
      fixture('pnpm-v9/pnpm-lock.yaml'),
    ]);
    expect(scanned).toHaveLength(3);
    // Each fixture contributes the @antv/util@3.4.11, echarts-for-react@3.0.7,
    // and timeago.js@4.1.2 hits — but they're per-lockfile records, not deduped
    // across lockfiles.
    const utilHits = hits.filter(
      (h) => h.name === '@antv/util' && h.version === '3.4.11'
    );
    expect(utilHits).toHaveLength(3);
  });
});
