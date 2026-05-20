# Skip `fixtures` directories in `findLockfiles`

## Problem

When `shai-hulud-check` is run on a parent directory that contains this repository, `findLockfiles` recurses into `test/fixtures/` and treats the deliberately-poisoned fixture lockfiles as real scan targets. This produces false hits.

## Solution

Add `'fixtures'` to the `SKIP_DIRS` set in `lib.mjs`. This set already gates directory recursion for `node_modules`, `.git`, `.yarn`, and `.pnpm-store`.

## Change

**File:** `lib.mjs:479`

```js
// before
const SKIP_DIRS = new Set(['node_modules', '.git', '.yarn', '.pnpm-store']);

// after
const SKIP_DIRS = new Set(['node_modules', '.git', '.yarn', '.pnpm-store', 'fixtures']);
```

## Scope

- One line changed in `lib.mjs`.
- No changes to `cli.mjs`, tests, or any other file.
- Existing tests pass fixture paths explicitly to `scan()` and do not use `findLockfiles`, so nothing breaks.
- Trade-off: any project with a directory literally named `fixtures` that contains real lockfiles will have those skipped. This is an acceptable edge case for a lockfile scanner.
