import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const mod = {};
const notices = [];
const obsidian = new Proxy({ Notice: class { constructor(message) { notices.push(message); } } },
    { get: (target, name) => target[name] ?? class {} });
new Function('module', 'require', readFileSync('main.js', 'utf8'))(mod, name => {
    if (name === 'obsidian') return obsidian;
    if (name === 'electron') return {};
    return createRequire(import.meta.url)(name);
});
const plugin = new mod.exports.default();
const initial = 'a.png ![a](a.png) ![b](a.png) ![c](file:///x.jpg) ![d](bad.png) ![e](bad.png)';
let note = initial;
const calls = [];
plugin.app = {
    workspace: { getActiveFile: () => ({}) },
    vault: {
        adapter: { basePath: '/vault' },
        read: async () => initial,
        process: async (_, update) => { note = update(note); },
    },
};
plugin.getActiveCloudProviderName = () => 'test';
plugin.getActiveCloudProvider = () => ({
    upload: async path => {
        calls.push(path);
        return { success: !path.endsWith('bad.png'), publicUrl: 'https://example.org/$&' + path };
    },
});
await plugin.uploadAllImagesToCloud();
assert.deepEqual(calls, ['/x.jpg', '/vault/a.png', '/vault/bad.png']);
assert.equal(note, 'a.png ![a](https://example.org/$&/vault/a.png) ![b](https://example.org/$&/vault/a.png) ![c](https://example.org/$&/x.jpg) ![d](bad.png) ![e](bad.png)');
note = initial + ' edited';
await plugin.uploadAllImagesToCloud();
assert.equal(note, initial + ' edited');
assert.match(notices.at(-1), /Note changed/);
