// Character replacements: how some characters travel between this panel, or the API, and the server.

import * as api from '../core/api.js';
import { h } from '../core/dom.js';
import { store } from '../core/store.js';
import { act } from '../ui/act.js';
import { badge, pageHead } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { entriesCard } from './entries.js';

function edit(old) {
	return openForm({
		title: old ? 'Change the replacement of ' + old.key : 'Add a character replacement', submit: old ? 'Save' : 'Add replacement',
		fields: [
			{ name: 'characters', label: 'Characters', required: true, placeholder: '+', help: '1 to 4 bytes, without letters or digits.', when: () => !old },
			{ name: 'token', label: 'They travel as', required: true, value: old?.value, placeholder: '-p-', help: '2 to 16 bytes.' },
			currentPassword(),
		],
		action: ({ characters = old?.key, token, password }) => act(api.setReplacement(characters, token, password)),
	});
}

export function replacementsView() {
	return [
		pageHead({ title: 'Character replacements', text: 'Some characters can\'t travel as they are to the API. This panel makes the replacements by itself: you only need this if a proxy or a firewall in front of Turbo refuses other ones.' }),
		entriesCard({
			title: 'Replacements', add: 'Add replacement', onadd: () => edit(), none: 'No replacements.',
			entries: store.server.replacements.map((entry) => ({
				name: entry.key, detail: h('code', null, entry.value), side: entry.fixed && badge('Fixed'), edit: entry.fixed ? null : () => edit(entry),
				remove: entry.fixed ? null : () => openForm({ title: 'Delete the replacement of ' + entry.key + '?', danger: true, submit: 'Delete', fields: [currentPassword()], action: ({ password }) => act(api.deleteReplacement(entry.key, password)) }),
			})),
		}),
	];
}
