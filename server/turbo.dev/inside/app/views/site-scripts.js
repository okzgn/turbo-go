// Scripts of a host: the programs that run them, with which user, and where they can write.

import * as api from '../core/api.js';
import { hostOf } from '../core/model.js';
import { loadHost, loadSubdomains, store } from '../core/store.js';
import { asExtension, PREPROCESSOR_FORMATS } from '../core/values.js';
import { act, actOn } from '../ui/act.js';
import { badge, button, card, settingRow } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { h } from '../core/dom.js';
import { entriesCard } from './entries.js';

function editPreprocessor(host, old) {
	return openForm({
		title: old ? 'Change the preprocessor' : 'Add a preprocessor', submit: old ? 'Save' : 'Add preprocessor',
		fields: [
			{ name: 'extension', label: 'Extension', value: old?.extension, placeholder: 'php', disabled: !!old, optional: false, help: old ? null : 'Empty: the files without an extension.' },
			{ name: 'program', label: 'Program', type: 'format', formats: PREPROCESSOR_FORMATS, formatLabel: 'How it runs', required: true, value: old?.program, placeholder: '/usr/bin/php-cgi' },
			currentPassword('A preprocessor runs programs on the server.'),
		],
		action: ({ extension, program, password }) => actOn(host, api.setPreprocessor(host, asExtension(extension), program, password)),
	});
}

function preprocessorsCard(host, preprocessors) {
	return entriesCard({
		title: 'Preprocessors', text: 'The program that runs the files of each extension.', add: 'Add preprocessor', onadd: () => editPreprocessor(host), none: 'None: this host only serves files.',
		entries: Object.entries(preprocessors).map(([extension, program]) => {
			const format = PREPROCESSOR_FORMATS.find((one) => one.unwrap(program) != null);
			return {
				name: extension ? '.' + extension : 'Without an extension', detail: h('code', null, format.unwrap(program)), side: badge(format.id.toUpperCase()),
				edit: () => editPreprocessor(host, { extension, program }),
				remove: () => openForm({
					title: 'Delete the preprocessor of ' + (extension ? '.' + extension : 'the files without an extension') + '?', danger: true, submit: 'Delete', text: 'Its files would be served as text, their source code included.',
					fields: [currentPassword()], action: ({ password }) => actOn(host, api.deletePreprocessor(host, extension, password)),
				}),
			};
		}),
	});
}

/** A subdomain may use the account of its site: what changes in one is read again in all of them. */
function actOnUsers(host, request) {
	return act(request, {
		title: host.name,
		after: async () => {
			await loadSubdomains(host.domain);
			const read = store.subdomains.get(host.domain).map(({ sub }) => hostOf(host.domain, sub)).filter(({ name }) => store.hosts.has(name));
			await Promise.all(read.map(loadHost));
		},
	});
}

function editUser(host, { user, userOf }) {
	const saved = userOf ? '' : user;
	return openForm({
		title: 'User of ' + host.name,
		text: userOf ? 'Its scripts run with the user of ' + userOf + ', and can read what it has. To separate them, name a user of their own.' : null,
		fields: [
			{
				name: 'user', label: 'User', value: saved, placeholder: 'tb-…',
				help: 'tb- and up to 17 lowercase letters, digits, - or _.' + (userOf ? '' : host.sub ? ' Empty: that of its site.' : ' Empty: the name that Turbo gives it.'),
				problem: (value) => (value.trim() === saved ? (saved ? 'It is the one that it has' : 'Write a name') : ''),
			},
			currentPassword(),
		],
		action: (values) => actOnUsers(host, api.setUser(host, values.user.trim(), values.password)),
	});
}

function editUserPassword(host, { user, userHasPassword }) {
	return openForm({
		title: 'Password of ' + user, text: 'To use the account outside Turbo, for instance over SSH. The scripts don\'t need it.',
		fields: [
			{ name: 'userPassword', label: 'New password', type: 'new-password', help: '12 to 64 bytes.' + (userHasPassword ? ' Empty: the account is left without one.' : ''), required: !userHasPassword },
			{ name: 'again', label: 'Repeat it', type: 'new-password', optional: false, when: (values) => !!values.userPassword, problem: (value, values) => (value === values.userPassword ? '' : 'The two passwords are different') },
			currentPassword('That of the panel.'),
		],
		action: (values) => actOnUsers(host, api.setUserPassword(host, values.userPassword, values.password)),
	});
}

function editWritable(host, { writable }) {
	return openForm({
		title: 'Writable folders of ' + host.name,
		fields: [
			{ name: 'folders', label: 'Folders', value: writable, placeholder: 'uploads, data/cache', help: 'Separated by commas. /: all of them. Empty: none.' },
			currentPassword(),
		],
		action: ({ folders, password }) => actOnUsers(host, api.setWritable(host, folders, password)), // Also the same ones: their permissions are set again
	});
}

export function scriptsTab(host, { settings, preprocessors }) {
	const { sitesHaveUsers } = store.server.panel;
	const folders = settings.writable;
	return [
		preprocessorsCard(host, preprocessors),
		sitesHaveUsers && card({ title: 'Permissions', text: 'The scripts of each site run with a user of the system of their own, which can\'t reach the other sites.' },
			settingRow('User', (settings.user || 'Being made') + (settings.userOf ? ', that of ' + settings.userOf : ''), button('Change', () => editUser(host, settings))),
			!settings.userOf && settings.user && settingRow('Password of the user', settings.userHasPassword ? 'Set' : 'None: only Turbo uses the account', button('Change', () => editUserPassword(host, settings))),
			settingRow('Writable folders', !folders ? 'None' : folders === '/' ? 'All of them' : folders.split(',').join(', '), button('Change', () => editWritable(host, settings)))),
	];
}
