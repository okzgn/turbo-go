// Error pages: what is answered with each HTTP code.

import * as api from '../core/api.js';
import { h } from '../core/dom.js';
import { store } from '../core/store.js';
import { act } from '../ui/act.js';
import { pageHead } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { entriesCard } from './entries.js';

const ANY = '0'; // The code of the page of every other error

function edit(old) {
	return openForm({
		title: old ? 'Change the page of ' + (old.key === ANY ? 'the other errors' : old.key) : 'Add an error page', submit: old ? 'Save' : 'Add page',
		fields: [
			{ name: 'code', label: 'HTTP code', required: true, value: old?.key, placeholder: '404', help: 'From 400 to 599.', when: () => !old },
			{ name: 'template', label: 'Page', type: 'lines', required: true, value: old?.value, help: 'Text or HTML, up to 2,048 bytes. {TURBO_RESPONSE_CODE} is the code. It runs no scripts and loads nothing from outside.' },
			currentPassword(),
		],
		action: ({ code = old?.key, template, password }) => act(api.setResponse(code.trim(), template, password)),
	});
}

export function responsesView() {
	return [
		pageHead({ title: 'Error pages' }),
		entriesCard({
			title: 'Pages by code', text: 'For every site.', add: 'Add error page', onadd: () => edit(), none: 'No error pages.',
			entries: store.server.responses.map((entry) => ({
				name: entry.key === ANY ? 'Any other error' : entry.key, detail: h('code', null, entry.value), edit: () => edit(entry),
				remove: entry.fixed ? null : () => openForm({ title: 'Delete the page of ' + entry.key + '?', text: 'That error will have the page of any other one.', danger: true, submit: 'Delete', fields: [currentPassword()], action: ({ password }) => act(api.deleteResponse(entry.key, password)) }),
			})),
		}),
	];
}
