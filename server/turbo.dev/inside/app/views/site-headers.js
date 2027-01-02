// Headers of a host.

import * as api from '../core/api.js';
import { VALUE_FORMATS } from '../core/values.js';
import { actOn } from '../ui/act.js';
import { currentPassword, openForm } from '../ui/form.js';
import { entriesCard, valueDetail } from './entries.js';

function edit(host, old) {
	return openForm({
		title: old ? 'Change the header' : 'Add a header', submit: old ? 'Save' : 'Add header',
		fields: [
			{ name: 'name', label: 'Name', required: true, value: old?.name, placeholder: 'Cache-Control' },
			{ name: 'value', label: 'Value', type: 'format', formats: VALUE_FORMATS, formatLabel: 'How the value is given', required: true, value: old?.value, placeholder: 'max-age=3600' },
			currentPassword('A header can change how browsers take the pages.'),
		],
		action: async ({ name, value, password }) => {
			const wanted = name.trim();
			const renamed = old && old.name.toLowerCase() !== wanted.toLowerCase(); // In other capitals, it replaces the one that there was
			await actOn(host, api.setHeader(host, wanted, value, password));
			if (renamed) { await actOn(host, api.deleteHeader(host, old.name, password)); }
		},
	});
}

export function headersTab(host, { headers }) {
	return entriesCard({
		title: 'Headers', text: 'They go with every file and script of this host, and replace those of the same name.', add: 'Add header', onadd: () => edit(host), none: 'No headers.',
		entries: Object.entries(headers).map(([name, value]) => ({
			name, detail: valueDetail(value), edit: () => edit(host, { name, value }),
			remove: () => openForm({ title: 'Delete the header ' + name + '?', danger: true, submit: 'Delete', fields: [currentPassword()], action: ({ password }) => actOn(host, api.deleteHeader(host, name, password)) }),
		})),
	});
}
