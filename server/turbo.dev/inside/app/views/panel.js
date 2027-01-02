// Access and folders: who signs in to the panel, from where, and where the sites are.

import * as api from '../core/api.js';
import { store } from '../core/store.js';
import { hasOwnHost } from '../core/values.js';
import { act } from '../ui/act.js';
import { button, card, notice, pageHead, settingRow } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { h } from '../core/dom.js';

const changeUser = () => openForm({
	title: 'Change the user', text: 'The other sessions are closed.',
	fields: [{ name: 'user', label: 'New user', required: true, help: '1 to 24 bytes.' }, currentPassword()],
	action: ({ user, password }) => act(api.setValue('U', user, password)),
});

const changePassword = () => openForm({
	title: 'Change the password', text: 'The other sessions are closed.',
	fields: [
		{ name: 'next', label: 'New password', type: 'new-password', required: true, help: '12 to 64 bytes.' },
		{ name: 'again', label: 'Repeat it', type: 'new-password', required: true, problem: (value, values) => (value === values.next ? '' : 'The two passwords are different') },
		currentPassword(),
	],
	action: ({ next, password }) => act(api.setValue('P', next, password)),
});

const closeSessions = () => openForm({
	title: 'Close every session?', text: 'In every browser and API client. This one goes on with a new session.', submit: 'Close sessions', danger: true,
	fields: [currentPassword()], action: ({ password }) => act(api.closeSessions(password), { unsaved: false }),
});

const changeHosts = (hosts) => openForm({
	title: 'Where the panel answers',
	fields: [
		{ name: 'hosts', label: 'Hosts and networks', value: hosts, placeholder: 'admin.example.com, 203.0.113.0/24', help: 'Separated by commas. Use a host that serves no site. The networks (CIDR) limit who gets in. Empty: any host.' },
		currentPassword(),
	],
	action: (values) => act(api.setValue('PA', values.hosts.trim(), values.password)),
});

/** Every value may come from the new directory: the page is loaded again. */
async function changeDirectory(directory) {
	let message = '';
	const done = await openForm({
		title: 'Change the sites directory', text: 'If it has a turbo.config, all of it applies, the user and the password too.',
		fields: [{ name: 'directory', label: 'Directory', required: true, value: directory }, currentPassword()],
		action: async (values) => { message = (await api.setValue('M', values.directory, values.password)).message; },
	});
	if (!done) { return; }
	await openForm({ title: 'The sites directory is another one', text: message, submit: 'Load the panel again', action: async () => {} });
	location.reload();
}

export function panelView() {
	const { panel, values } = store.server;
	return [
		pageHead({ title: 'Access and folders' }),
		card({ title: 'Account' },
			settingRow('User', 'The name to sign in.', button('Change', changeUser)),
			settingRow('Password', panel.defaultPassword ? 'It is the default one: change it.' : 'Turbo only keeps its hash.', button('Change', changePassword)),
			settingRow('Sessions', 'Each one ends after 10 minutes without use.', button('Close every session', closeSessions))),
		card({ title: 'Where the panel answers', actions: button('Change', () => changeHosts(panel.hosts)) },
			!hasOwnHost(panel.hosts) && h('div', { class: 'card-body' }, notice('The panel has no host of its own: it shares its origin with the sites, and a page served by Turbo could use its session.', { kind: 'warn' })),
			settingRow('Hosts and networks', panel.hosts || 'Any host')),
		card({ title: 'Sites directory' }, settingRow(h('code', null, values.M), 'Where the sites and turbo.config are.', button('Change', () => changeDirectory(values.M)))),
	];
}
