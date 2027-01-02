// Overview of a host: its subdomains, its other names, and its deletion.

import * as api from '../core/api.js';
import { h } from '../core/dom.js';
import { hostOf } from '../core/model.js';
import { go, toHost, toPage } from '../core/router.js';
import { forgetHost, loadSubdomains, store } from '../core/store.js';
import { act, actOn, quickly } from '../ui/act.js';
import { button, card, empty, row, settingRow } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { httpsBadge } from './certificate-state.js';
import { entriesCard } from './entries.js';

async function addSubdomain(host) {
	let sub;
	const added = await openForm({
		title: 'Add a subdomain', submit: 'Add subdomain',
		fields: [{ name: 'sub', label: 'Subdomain', required: true, placeholder: 'blog', help: ({ sub: typed }) => 'It serves ' + (typed?.trim() || 'blog') + '.' + host.domain + '. With *, every other subdomain.' }],
		action: (values) => { sub = values.sub.trim().toLowerCase(); return act(api.addSubdomain(host.domain, sub), { title: host.name, after: () => loadSubdomains(host.domain) }); },
	});
	if (added) { go(toHost(hostOf(host.domain, sub))); }
}

export function subdomainsCard(host, subdomains) {
	const others = subdomains.filter(({ sub }) => sub);
	return card({ title: 'Subdomains', text: 'Each one has its own files and settings.', actions: button('Add subdomain', () => addSubdomain(host), { iconName: 'add' }) },
		others.length ? others.map(({ sub, settings }) => row({ name: sub + '.' + host.domain, href: toHost(hostOf(host.domain, sub)), side: httpsBadge(settings) })) : empty('No subdomains.'));
}

function aliasesCard(host, aliases) {
	return entriesCard({
		title: 'Aliases', text: 'Other domains that show these same files.', add: 'Add alias', none: 'No aliases.',
		onadd: () => openForm({
			title: 'Add an alias', submit: 'Add alias',
			fields: [{ name: 'alias', label: 'Domain', required: true, placeholder: 'example.org' }],
			action: ({ alias }) => actOn(host, api.addAlias(host, alias.trim())),
		}),
		entries: aliases.map((alias) => ({
			name: alias,
			remove: () => openForm({ title: 'Delete the alias ' + alias + '?', text: 'It will no longer show ' + host.name + '.', danger: true, submit: 'Delete', action: () => actOn(host, api.deleteAlias(host, alias)) }),
		})),
	});
}

/** The redirections between a site and its www exclude each other: the one in use is turned off first. */
function changeWww(host, settings, wanted) {
	return quickly(host.name, async () => {
		if (settings.wwwToRoot) { await actOn(host, api.setWwwToRoot(host, false)); }
		if (settings.rootToWww) { await actOn(host, api.setRootToWww(host, false)); }
		if (wanted === 'root') { await actOn(host, api.setWwwToRoot(host, true)); }
		if (wanted === 'www') { await actOn(host, api.setRootToWww(host, true)); }
	});
}

function addressCard(host, settings) {
	const select = h('select', { class: 'input select-inline', 'aria-label': 'Main address', onchange: (event) => changeWww(host, settings, event.target.value) },
		h('option', { value: '' }, 'No redirect'),
		h('option', { value: 'root' }, 'www goes to ' + host.domain),
		h('option', { value: 'www' }, host.domain + ' goes to www'));
	select.value = settings.wwwToRoot ? 'root' : settings.rootToWww ? 'www' : '';
	return card({ title: 'Main address' }, settingRow('Redirect www', 'So that the site has a single address for its visitors and for the search engines.', select));
}

async function deleteHost(host) {
	await openForm({
		title: 'Delete ' + host.name + ' for good?', danger: true, submit: host.sub ? 'Delete subdomain' : 'Delete site',
		text: 'Its folder is deleted from the disk, with its files' + (host.sub ? '' : ' and its subdomains') + '. This can\'t be undone.',
		fields: [currentPassword()],
		action: ({ password }) => act(api.deleteHost(host, password), { title: host.name, after: async () => { go(host.sub ? toHost(hostOf(host.domain)) : toPage('sites')); await forgetHost(host); } }),
	});
}

export function overviewTab(host, { settings, aliases }) {
	return [
		!host.sub && subdomainsCard(host, store.subdomains.get(host.domain)),
		aliasesCard(host, aliases),
		!host.sub && !host.domain.startsWith('*') && addressCard(host, settings),
		card({
			title: host.sub ? 'Delete this subdomain' : 'Delete this site', text: 'With its folder and its files, for good.',
			actions: button(host.sub ? 'Delete subdomain' : 'Delete site', () => deleteHost(host), { kind: 'quiet-danger' }),
		}),
	];
}
