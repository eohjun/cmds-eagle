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
await Promise.all([plugin.uploadAllImagesToCloud(), plugin.uploadAllImagesToCloud()]);
assert.deepEqual(calls, ['/x.jpg', '/vault/a.png', '/vault/bad.png']);
assert.equal(note, 'a.png ![a](https://example.org/$&/vault/a.png) ![b](https://example.org/$&/vault/a.png) ![c](https://example.org/$&/x.jpg) ![d](bad.png) ![e](bad.png)');
note = initial + ' edited';
await Promise.all([plugin.uploadAllImagesToCloud(), plugin.uploadAllImagesToCloud()]);
assert.equal(note, initial + ' edited');
assert.match(notices.at(-1), /Note changed/);
plugin.app.vault.read = async () => { throw new Error('read failed'); };
await assert.rejects(plugin.uploadAllImagesToCloud(), /read failed/);
assert.equal(plugin.uploadingAll, false);

const drive = new mod.exports.default();
const config = { enabled: true, accessToken: 'test', refreshToken: 'one', driveFolder: 'Album' };
drive.settings = { activeCloudProvider: 'googledrive', cloudProviders: { googledrive: config } };
const resolve = () => drive.getActiveCloudProvider().ensureFolder('Album');
const ok = json => ({ status: 200, json });
for (const result of [new Error('offline'), { status: 403, json: { files: [] } }, ok({}), ok({ files: [{}] }),
    ok({ files: [], incompleteSearch: true }), ok({ files: [], nextPageToken: 'repeat' })]) {
    const methods = [];
    obsidian.requestUrl = async req => {
        methods.push(req.method);
        if (result instanceof Error) throw result;
        return result;
    };
    await assert.rejects(resolve());
    assert.deepEqual(methods, result.json?.nextPageToken ? ['GET', 'GET'] : ['GET']);
}
let searches = 0, creates = 0;
obsidian.requestUrl = async req => {
    if (req.method === 'GET') {
        searches++;
        return ok(req.url.includes('pageToken=next') ? { files: [] } : { files: [], nextPageToken: 'next' });
    }
    creates++;
    return ok({ id: 'folder' });
};
assert.deepEqual(await Promise.all([resolve(), resolve()]), ['folder', 'folder']);
assert.deepEqual([searches, creates], [2, 1]);
// The folder was deleted outside the plugin. Concurrent lookups must
// create one replacement, then an independent upload must recheck Drive.
const methods = [];
obsidian.requestUrl = async req => {
    methods.push(req.method);
    return req.method === 'GET' ? ok({ files: [] }) : ok({ id: 'replacement' });
};
assert.deepEqual(await Promise.all([resolve(), resolve()]), ['replacement', 'replacement']);
assert.deepEqual(methods, ['GET', 'POST']);

const requests = [];
obsidian.requestUrl = async req => {
    requests.push(req);
    if (req.method === 'GET') return ok({ files: [{ id: 'current' }] });
    return ok({ id: 'file' });
};
const upload = await drive.getActiveCloudProvider().upload('manifest.json', 'fixture.json', 'application/json');
assert.equal(upload.success, true, upload.error);
assert.deepEqual(requests.map(req => req.method), ['GET', 'POST', 'POST']);
assert.match(requests[1].url, /uploadType=multipart/);
assert.ok(requests[1].body.includes('"parents":["current"]'));

config.refreshToken = 'two';
obsidian.requestUrl = async req => {
    assert.equal(req.method, 'GET');
    return ok({ files: [{ id: 'other' }] });
};
assert.equal(await resolve(), 'other');
