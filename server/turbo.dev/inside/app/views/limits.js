// Limits and times: the numbers of the server, which are changed together and asked for the password once.

import * as api from '../core/api.js';
import { h } from '../core/dom.js';
import { ApiError } from '../core/errors.js';
import { formatBytes } from '../core/format.js';
import { changed, loadServer, setUnsaved, store } from '../core/store.js';
import { button, card, pageHead } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { say } from '../ui/toast.js';

/** To add a setting, add it here: its key is that of set<KEY>. */
const GROUPS = [
	{
		title: 'Requests of each client', text: 'Who goes over them gets 429 and waits for 5 seconds.', settings: [
			['CII', 'Maximum requests per window', 'In each counting window.'],
			['CIS', 'Counting window', 'From 10 to 50,000.', 'ms'],
			['CIL', 'Counter reset', 'The count starts again after this time, at the end of a window.', 'ms'],
			['CGL', 'Global limit', 'Per second, among all the clients. 0: no limit.'],
		],
	},
	{
		title: 'Time for each request', text: 'With their unit: 500ms, 10s, 5m.', settings: [
			['RT', 'Total request read', 'Body included: uploads need more. 0s: no limit.'],
			['RHT', 'Header read', 'At most, half of the total. 0s: the total one.'],
			['WT', 'Response write', 'Also the time of a script. 0s: no limit.'],
			['WFT', 'File write (downloads)', '0s: the one of a response.'],
			['IT', 'Idle connection close', '0s: the total request read.'],
			['BT', 'Silence of a proxy', 'Without a byte in either direction. 0s: no limit.'],
		],
	},
	{
		title: 'Size of each request', settings: [
			['MUB', 'Max. size of URIs', 'From 40 to 10,240.', 'bytes'],
			['MHB', 'Max. size of headers', 'With the URI: leave 2,048 more than for it.', 'bytes'],
			['MBB', 'Max. body size', (value) => 'Also of an upload' + (Number(value) ? ': ' + formatBytes(value) : '') + '.', 'bytes'],
		],
	},
	{
		title: 'Work at a time', settings: [
			['CGP', 'Concurrent CGI processes', '0: four for each processor.'],
			['BR', 'Concurrent requests to a backend', 'From 16 to 10,000. A client may hold a quarter.'],
		],
	},
];

const LABELS = Object.fromEntries(GROUPS.flatMap(({ settings }) => settings.map(([key, label]) => [key, label])));

const draft = new Map(); // What has been written and not applied, by its key

/**
 * Applies changes ([key, value]) one by one. Some depend on others (the window and its requests, the two times of
 * reading): what is refused is tried once more when the others are in. Returns { messages, problems: [[key, reason]] }.
 */
export async function applyValues(changes, password, setValue) {
	const messages = new Set();
	let left = changes, problems = [];
	for (let turn = 0; turn < 2 && left.length; turn++) {
		problems = [];
		for (const [key, value] of left) {
			try { messages.add((await setValue(key, value, password)).message); }
			catch (error) {
				if (!(error instanceof ApiError)) { throw error; }
				if (error.message === 'Value unchanged') { continue; } // Written in another way: 5s and 5000ms
				if (error.status !== 400 || /password/i.test(error.message)) { throw error; } // It would be the same with the rest, and five wrong ones close the session
				problems.push([key, error.message]);
			}
		}
		if (problems.length === left.length) { break; }
		left = problems.map(([key]) => changes.find(([other]) => other === key));
	}
	return { messages: [...messages], problems };
}

function apply() {
	return openForm({
		title: 'Apply the changes?', submit: 'Apply',
		text: [...draft].map(([key, value]) => LABELS[key] + ': ' + store.server.values[key] + ' → ' + value).join('\n'),
		fields: [currentPassword()],
		action: async ({ password }) => {
			const changes = [...draft];
			let result;
			try { result = await applyValues(changes, password, api.setValue); }
			finally { // Some may be in even if it then failed
				await loadServer();
				for (const [key, value] of changes) { if (String(store.server.values[key]) === value) { draft.delete(key); } }
				changed();
			}
			if (result.messages.length) {
				setUnsaved(true);
				say(result.messages.join('. '));
			}
			for (const [key] of changes) { if (!result.problems.some(([refused]) => refused === key)) { draft.delete(key); } }
			changed();
			if (result.problems.length) { throw new ApiError(result.problems.map(([key, reason]) => LABELS[key] + ': ' + reason).join('\n'), 400); }
		},
	});
}

function settingField([key, label, help, unit], oninput) {
	const saved = String(store.server.values[key] ?? '');
	const value = draft.get(key) ?? saved;
	const helpLine = h('p', { class: 'field-help', id: 'help-' + key });
	const showHelp = (now) => { helpLine.textContent = typeof help === 'function' ? help(now) : help; };
	showHelp(value);
	const input = h('input', { class: 'input', id: 'value-' + key, type: 'text', inputmode: unit ? 'numeric' : null, autocomplete: 'off', spellcheck: 'false', value, 'aria-describedby': 'help-' + key, oninput: () => {
		const now = input.value.trim();
		if (now === saved || !now) { draft.delete(key); } else { draft.set(key, now); }
		showHelp(now);
		oninput();
	} });
	return h('div', { class: 'field' }, h('label', { class: 'field-label', for: 'value-' + key }, label),
		unit ? h('div', { class: 'input-affixed' }, input, h('span', { class: 'input-affix' }, unit)) : input, helpLine);
}

export function limitsView() {
	const count = h('p', { role: 'status' });
	const bar = h('div', { class: 'changes-bar' }, count, button('Discard', () => { draft.clear(); changed(); }, { kind: 'quiet' }), button('Apply changes', apply, { kind: 'primary' }));
	const update = () => {
		bar.hidden = !draft.size;
		count.textContent = draft.size + (draft.size === 1 ? ' change' : ' changes') + ' to apply';
	};
	update();
	return [
		pageHead({ title: 'Limits and times', text: 'They apply to every site, and to this panel.' }),
		GROUPS.map(({ title, text, settings }) => card({ title, text }, h('div', { class: 'card-body fields-grid' }, settings.map((setting) => settingField(setting, update))))),
		bar,
	];
}
