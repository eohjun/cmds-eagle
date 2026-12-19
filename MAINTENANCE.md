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
