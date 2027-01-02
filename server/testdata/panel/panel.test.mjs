// Tests of the panel's modules that need no browser: node --test server/testdata/panel/
// TestThePanelInNode runs them with the others, if Node.js is installed.

import assert from 'node:assert/strict';
import { beforeEach, mock, test } from 'node:test';

const kept = new Map();
globalThis.sessionStorage = { getItem: (key) => kept.get(key) ?? null, setItem: (key, value) => kept.set(key, value), removeItem: (key) => kept.delete(key) };
globalThis.location = { protocol: 'https:', hash: '', assign() {}, reload() {} };

const app = '../../turbo.dev/inside/app/';
const { ApiError } = await import(app + 'core/errors.js');
const encoding = await import(app + 'core/encoding.js');
const values = await import(app + 'core/values.js');
const api = await import(app + 'core/api.js');
const model = await import(app + 'core/model.js');
const router = await import(app + 'core/router.js');
const certificates = await import(app + 'core/certificates.js');
const { loadHost, store } = await import(app + 'core/store.js');
const { formatBytes, fromDateInput, toDateInput } = await import(app + 'core/format.js');
const { hasToStay } = await import(app + 'ui/toast.js');
const { applyValues } = await import(app + 'views/limits.js');
const { passwordReason } = await import(app + 'views/site-routing.js');
const { uploadProblem } = await import(app + 'views/site-files.js');

const site = model.hostOf('example.com');
const blog = model.hostOf('example.com', 'blog');

/** The server: what is sent goes to sent, and answer(action, parameters) gives [status, text, headers], or throws. */
let sent, answer;
beforeEach(() => {
	sent = [];
	answer = () => [200, 'Done'];
	encoding.setReplacements([]);
	globalThis.fetch = async (url, { body }) => {
		const request = [url.replace('/admin:inside:', ''), Object.fromEntries(body)];
		sent.push(request);
		const [status, text, headers] = await answer(...request);
		return new Response(text, { status, headers });
	};
});

test('a text with character replacements travels with them, or not at all', () => {
	encoding.setReplacements([['+', '-p-'], ['&', '-a-'], ['++', '-pp-']]);
	assert.equal(encoding.encode('a+b&c++'), 'a-p-b-a-c-pp-');
	assert.equal(encoding.decode('a-p-b-a-c-pp-'), 'a+b&c++');
	assert.throws(() => encoding.encode('a-p-b'), ApiError); // The server would read a+b
});

test('each action is sent to the host that it is given', async () => {
	encoding.setReplacements([['+', '-p-']]);
	await api.setHeader(blog, 'X-A', 'a+b', 'secret');
	await api.deleteRewrite(site, '/x');
	assert.deepEqual(sent, [
		['addHeader', { s: 'example.com', d: 'blog', a: 'X-A', b: 'a-p-b', c: 'secret' }],
		['delRewrite', { s: 'example.com', d: '', a: '/x' }],
	]);
});

test('the extension of a preprocessor is sent as it is: the server makes no replacements in it', async () => {
	encoding.setReplacements([['.', '-d-']]);
	await api.setPreprocessor(site, 'a.b', '/usr/bin/php-cgi', 'secret');
	await api.deletePreprocessor(site, 'a.b', 'secret');
	assert.deepEqual(sent.map(([, parameters]) => parameters.a), ['a.b', 'a.b']);
	await api.setMIME(site, 'a.b', 'text/x', 'secret'); // In those of a MIME type, it does
	assert.equal(sent[2][1].a, 'a-d-b');
});

test('a slow answer does not replace that of a later question', async () => {
	const waiting = [];
	answer = () => new Promise((resolve) => waiting.push(resolve));
	const data = (email) => [200, JSON.stringify({ '!': { E: email } })];
	const first = loadHost(site), second = loadHost(site);
	while (waiting.length < 2) { await new Promise(setImmediate); }
	waiting[1](data('new%40example.com'));
	await second;
	waiting[0](data('old%40example.com'));
	await first;
	assert.equal(store.hosts.get('example.com').settings.email, 'new@example.com');
});

test('what the server refuses is an ApiError with its reason', async () => {
	for (const [status, text, headers, expected] of [
		[400, 'Wrong current password', {}, /^Wrong current password$/],
		[429, 'x', { 'Retry-After': '5' }, /wait 5 seconds/],
		[400, '<html>', { 'X-Turbo-Login': 'required' }, /session has ended/],
	]) {
		answer = () => [status, text, headers];
		await assert.rejects(api.addSite('a.example'), (error) => error instanceof ApiError && expected.test(error.message));
	}
});

test('an address of the panel says the host and the tab, and comes back the same', () => {
	assert.deepEqual(router.parseRoute(router.toHost(blog, 'headers')), { page: 'sites', host: blog, tab: 'headers' });
	assert.deepEqual(router.parseRoute(router.toHost(model.hostOf('*'))), { page: 'sites', host: model.hostOf('*'), tab: '' });
	assert.equal(router.parseRoute('#/%E0%A4%A').page, 'sites'); // Malformed
});

test('the targets of a proxy are written in the format that they have', () => {
	const formatOf = (value) => values.PROXY_FORMATS.find((format) => format.unwrap(value) != null);
	for (const [value, id, written] of [
		['http://127.0.0.1:3000', 'keep', 'http://127.0.0.1:3000'],
		['http://127.0.0.1:3000/{REWRITE_COMPLEMENT}', 'strip', 'http://127.0.0.1:3000'],
		['http://127.0.0.1:3000/v2/{REWRITE_COMPLEMENT}?a=1', 'other', 'http://127.0.0.1:3000/v2/{REWRITE_COMPLEMENT}?a=1'],
		["=IP == '::1' ? 'http://a' : ''", 'expression', "IP == '::1' ? 'http://a' : ''"],
	]) {
		const format = formatOf(value);
		assert.equal(format.id, id);
		assert.equal(format.unwrap(value), written);
		assert.equal(format.wrap(written), value);
	}
});

test('the password is asked for what the server asks it', () => {
	const rewrites = { '/api/': 'proxy>http://127.0.0.1:3000', '/old': '/new' };
	assert.equal(passwordReason(rewrites, '/old', '/newer'), '');
	assert.equal(passwordReason(rewrites, '/apis', '/x'), '');
	for (const [source, target] of [['/old', 'https://a.example'], ['/old', "='/a'"], ['/b/', 'proxy>http://[::1]:1'], ['/API/in', '/x'], ['/api', '/x']]) {
		assert.notEqual(passwordReason(rewrites, source, target), '', source + ' ' + target);
	}
});

test('the limits that depend on another one are tried again, and a wrong password stops', async () => {
	const limits = { RT: 10, RHT: 5 };
	const set = mock.fn(async (key, value) => {
		if (key === 'RHT' && value * 2 > limits.RT) { throw new ApiError('More than half of RT', 400); }
		limits[key] = value;
		return { message: key + ' saved' };
	});
	assert.deepEqual(await applyValues([['RHT', 20], ['RT', 60]], 'secret', set), { messages: ['RT saved', 'RHT saved'], problems: [] });
	assert.deepEqual((await applyValues([['RHT', 99], ['RT', 50]], 'secret', set)).problems, [['RHT', 'More than half of RT']]);
	const wrong = mock.fn(async () => { throw new ApiError('Wrong current password', 400); });
	await assert.rejects(applyValues([['RT', 1], ['IT', 1]], 'no', wrong), /Wrong/);
	assert.equal(wrong.mock.callCount(), 1); // Five of them close the session
});

test('an upload that is cut says which limit it may be', () => {
	const limits = { MBB: '1000', RT: '10s' };
	const cut = new ApiError('Network error: try again', 0);
	assert.match(uploadProblem(cut, 1001, limits).message, /"Max\. body size" \(1000 bytes\).*Nothing was changed/);
	assert.match(uploadProblem(cut, 10, limits).message, /"Total request read" \(10s\)/);
	assert.equal(uploadProblem(cut, 10, { MBB: '1000', RT: '0s' }), cut);
	const refused = new ApiError('Wrong current password', 400);
	assert.equal(uploadProblem(refused, 1001, limits), refused);
});

test('what an upload left out stays on the screen', () => {
	assert.ok(hasToStay('Data uploaded. Discarded: CON'));
	assert.ok(!hasToStay('Data uploaded'));
});

test('a certificate is followed once, until it is known how it ends', async (context) => {
	context.mock.timers.enable({ apis: ['setTimeout'] });
	let waiting = 2;
	answer = () => (waiting-- > 0 ? [202, '{"message":"Please wait"}'] : [200, 'In use']);
	const ended = [];
	certificates.followCertbot(site, (...how) => ended.push(how));
	certificates.followCertbot(site, () => assert.fail('followed twice'));
	assert.ok(certificates.isIssuing(site));
	assert.ok(!certificates.isIssuing(blog));
	for (let i = 0; i < 4; i++) {
		context.mock.timers.tick(5000);
		await new Promise(setImmediate);
		await new Promise(setImmediate);
	}
	assert.deepEqual(ended, [['In use', false]]);
	assert.ok(!certificates.isIssuing(site));
});

test('the error of the last attempt is not taken for that of this one', async () => {
	const answers = [[400, 'Old problem'], [202, '{"message":"Please wait"}']];
	answer = () => answers.shift();
	assert.deepEqual(await certificates.issue(site, { email: 'a@example.com' }, 'Old problem'), { message: 'Please wait', waiting: true });
});

test('sizes and dates', () => {
	assert.deepEqual([1000, 1048576, 1572864].map(formatBytes), ['1000 bytes', '1 MiB', '1.5 MiB']);
	assert.equal(fromDateInput(toDateInput(1830000000)), 1830000000);
});
