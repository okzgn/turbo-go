// Denied IPs.

import * as api from '../core/api.js';
import { formatDate, fromDateInput, toDateInput } from '../core/format.js';
import { store } from '../core/store.js';
import { act } from '../ui/act.js';
import { pageHead } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { entriesCard } from './entries.js';

const HOUR = 3600, DAY = 24 * HOUR;
const now = () => Math.floor(Date.now() / 1000);

function edit(old) {
	return openForm({
		title: old ? 'Change until when ' + old.address + ' is denied' : 'Deny an IP', submit: old ? 'Save' : 'Deny',
		fields: [
			{ name: 'address', label: 'Address', required: true, value: old?.address, disabled: !!old, placeholder: '203.0.113.7', help: 'IPv4 or IPv6, which denies its whole /64.' },
			{ name: 'time', label: 'For how long', type: 'select', value: old ? 'date' : String(DAY), options: [[String(HOUR), 'An hour'], [String(DAY), 'A day'], [String(7 * DAY), 'A week'], [String(30 * DAY), '30 days'], [String(365 * DAY), 'A year'], ['date', 'Until a date']] },
			{ name: 'date', label: 'Until', type: 'datetime-local', required: true, value: toDateInput(old ? old.until : now() + DAY), when: ({ time }) => time === 'date', problem: (value) => (fromDateInput(value) > now() ? '' : 'Choose a date that hasn\'t passed') },
			currentPassword(),
		],
		action: ({ address, time, date, password }) => act(api.deny(address.trim(), time === 'date' ? fromDateInput(date) : now() + Number(time), password)),
	});
}

export function deniedView() {
	const denied = store.server.denied.filter(({ until }) => until > now());
	return [
		pageHead({ title: 'Denied IPs' }),
		entriesCard({
			title: 'Addresses', text: 'They reach no site until their date..', add: 'Deny an IP', onadd: () => edit(), none: 'No address is denied.',
			entries: denied.map((entry) => ({
				name: entry.address, detail: 'Until ' + formatDate(entry.until), edit: () => edit(entry),
				remove: () => openForm({ title: 'Allow ' + entry.address + ' again?', submit: 'Allow', action: () => act(api.allow(entry.address)) }),
			})),
		}),
	];
}
