// The list of the sites.

import * as api from '../core/api.js';
import { h } from '../core/dom.js';
import { hostOf } from '../core/model.js';
import { go, toHost } from '../core/router.js';
import { store } from '../core/store.js';
import { act } from '../ui/act.js';
import { button, card, empty, pageHead, row } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { httpsBadge } from './certificate-state.js';

const SEARCH_FROM = 8; // With fewer sites, they are all in sight

let search = '';

async function addSite() {
	let domain;
	const added = await openForm({
		title: 'Add a site', submit: 'Add site',
		fields: [{ name: 'domain', label: 'Domain', required: true, placeholder: 'example.com', help: 'Turbo makes its folder. With *, it serves the requests for any other host.' }],
		action: (values) => { domain = values.domain.trim().toLowerCase(); return act(api.addSite(domain)); },
	});
	if (added) { go(toHost(hostOf(domain))); }
}

function forget(host) {
	return openForm({
		title: 'Forget the settings of ' + host.name + '?', danger: true, submit: 'Forget',
		text: 'Turbo forgets what it keeps for it' + (host.sub ? '' : ' and for its subdomains') + '. No folder is deleted.',
		fields: [currentPassword()], action: ({ password }) => act(api.deleteHost(host, password)),
	});
}

export function sitesView() {
	const { sites, dormant } = store.server;
	const list = h('div', null);
	const fill = () => {
		const found = sites.filter(({ domain }) => domain.includes(search.trim().toLowerCase()));
		list.replaceChildren(...(found.length
			? found.map(({ domain, settings }) => row({ name: domain === '*' ? '* (any other host)' : domain, href: toHost(hostOf(domain)), side: httpsBadge(settings) }))
			: [empty(sites.length ? 'No site has "' + search + '" in its name.' : 'There are no sites yet. Add the first one with its domain.')]));
	};
	fill();
	return [
		pageHead({ title: 'Sites', actions: button('Add site', addSite, { kind: 'primary', iconName: 'add' }) }),
		h('section', { class: 'card card-list' },
			sites.length >= SEARCH_FROM && h('div', { class: 'search' }, h('input', { class: 'input', id: 'search', type: 'search', placeholder: 'Find a site', 'aria-label': 'Find a site', value: search, oninput: (event) => { search = event.target.value; fill(); } })),
			list),
		dormant.length > 0 && card({ title: 'Sites without their folder', text: 'Turbo keeps their settings while their folder, or its @, isn\'t there or can\'t be read: they come back with it.' },
			dormant.map((host) => row({ name: host.name, side: button('Forget', () => forget(host), { kind: 'quiet-danger' }) }))),
	];
}
