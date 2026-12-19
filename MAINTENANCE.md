# Eagle image upload reliability

No inference model. The plugin uses Eagle, clipboard and cloud file APIs.
The explicit upload-all command now sends each distinct path once per run
and patches matched image destinations only. [Vault.process](https://docs.obsidian.md/Reference/TypeScript+API/Vault/process)
compares the current note with the original snapshot. Concurrent edits leave
the note untouched, though cloud uploads may already exist.
Drive sharing failures no longer produce a successful public link.
Timestamped names, thumbnail rendering and cloud settings are preserved.
Binary API calls now use ArrayBuffer-compatible types.

Isolated npm ci --ignore-scripts, npm run build, local ESLint and
node regression.mjs check the bundle against a fake editor and provider.
Five references use three uploads including one failed path. Plain text,
literal dollar sequences, failed references and concurrent edits survive.

## Build verification

2026-12-19, Node 22.22.3. Public npm registry metadata and packages only.
Direct versions are pinned. TypeScript 6.0.3 matches typescript-eslint 8.76.0
(peer range below 6.1), with bundler resolution and explicit Node 22 types.
The existing noImplicitAny and strictNullChecks checks remain enabled.
The build targets CommonJS ES2018 with Obsidian and Electron external.
No live host, credentials, external service, installation or release was tested.

## BRAT patch 1.7.3

2026-12-19. Synchronized the manifest, package and minimum app mapping.
Reinstalled the checkout from the lock with lifecycle scripts disabled.
Verified direct pins, type checking, lint, production build and offline
regressions. Root main.js matches the reviewed bundle byte for byte.
Checked the non-empty stylesheet and manifest and loaded settings with
a synthetic Obsidian host. GitHub publication is a separate step.

The tag workflow checks the tag with or without a leading v, rebuilds
without the tracked bundle present and compares bytes before publishing.
Local negative controls rejected an incorrect tag and a stale bundle.
Only one publisher should upload assets for the tag.

## Upload concurrency review

The upload-all command now locks before the first read and releases on
failure or completion. Drive providers sharing one configuration coalesce
only in-flight searches and creates for the same parent ID and folder name.
Success and failure both remove the pending entry. Each later upload
rechecks Drive so a moved or deleted folder cannot leave a stale ID.
Reconnecting with a different refresh token isolates pending requests. [Drive files.list](https://developers.google.com/workspace/drive/api/reference/rest/v3/files/list)
can return empty intermediate pages. Never create after a failed,
malformed or incomplete lookup. Offline cases exercise concurrent
commands, account changes, pagination, retry after rejection and external
deletion. The mock multipart upload checks the current parent ID.
