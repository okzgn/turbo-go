// The page of a host: a site or one of its subdomains, which have the same tabs.

import { h } from '../core/dom.js';
import { hasHTTPS, hostOf } from '../core/model.js';
import { toHost, toPage } from '../core/router.js';
import { changed, loadHost, loadSubdomains, store } from '../core/store.js';
import { button, linkButton, notice, pageHead } from '../ui/components.js';
import { httpsBadge } from './certificate-state.js';
import { filesTab } from './site-files.js';
import { headersTab } from './site-headers.js';
import { httpsTab } from './site-https.js';
import { overviewTab, subdomainsCard } from './site-overview.js';
import { routingTab } from './site-routing.js';
import { scriptsTab } from './site-scripts.js';

/** The tabs: to add one, add it here. draw(host, data) gets the host and what readHost gives of it. */
const TABS = [
	{ id: '', label: 'Overview', draw: overviewTab },
	{ id: 'https', label: 'HTTPS', draw: httpsTab },
	{ id: 'routing', label: 'Routing', draw: routingTab },
	{ id: 'headers', label: 'Headers', draw: headersTab },
	{ id: 'files', label: 'Files', draw: filesTab },
	{ id: 'scripts', label: 'Scripts', draw: scriptsTab },
];

const loading = new Set();
const problems = new Map(); // Name of the host -> why it couldn't be read

/** Reads a host the first time that it is opened. */
async function load(host) {
	if (loading.has(host.name) || problems.has(host.name)) { return; }
	loading.add(host.name);
	try {
		await loadSubdomains(host.domain);
		if (store.subdomains.get(host.domain).some(({ sub }) => sub === host.sub)) { await loadHost(host); }
	} catch (error) { problems.set(host.name, error.message); }
	loading.delete(host.name);
	changed();
}

const reachable = ({ domain, sub }) => !(sub || domain).startsWith('*');

export function siteView({ host, tab }) {
	const subdomains = store.subdomains.get(host.domain);
	const data = store.hosts.get(host.name);
	const withoutFiles = !host.sub && subdomains && !subdomains.some(({ sub }) => !sub); // A domain that only has subdomains
	const head = (beside) => pageHead({
		title: host.name, beside,
		above: h('nav', { class: 'crumbs', 'aria-label': 'Where this is' }, h('a', { href: toPage('sites') }, 'Sites'), host.sub && h('a', { href: toHost(hostOf(host.domain)) }, host.domain)),
		actions: data && reachable(host) && h('a', { class: 'button button-quiet', href: (hasHTTPS(data.settings) ? 'https://' : 'http://') + host.name, target: '_blank', rel: 'noopener noreferrer' }, 'Visit'),
	});

	if (problems.has(host.name)) {
		return [head(), notice(problems.get(host.name), { kind: 'bad', action: [button('Try again', () => { problems.delete(host.name); changed(); }), linkButton('See the sites', toPage('sites'))] })];
	}
	if (withoutFiles) {
		return [head(), notice('This domain has no files of its own (the folder @): only its subdomains are served.'), subdomainsCard(host, subdomains)];
	}
	if (!data || !subdomains) {
		if (subdomains && !subdomains.some(({ sub }) => sub === host.sub)) {
			return [head(), notice('There is no such subdomain.', { kind: 'bad', action: linkButton('See ' + host.domain, toHost(hostOf(host.domain))) })];
		}
		load(host);
		return [head(), h('p', { class: 'loading', role: 'status' }, 'Loading…')];
	}
	const open = TABS.find(({ id }) => id === tab) || TABS[0];
	return [
		head(h('div', { class: 'badges' }, httpsBadge(data.settings))),
		h('nav', { class: 'tabs', 'aria-label': 'Settings of ' + host.name }, TABS.map(({ id, label }) => h('a', { href: toHost(host, id), 'aria-current': id === open.id ? 'page' : null }, label))),
		open.draw(host, data),
	];
}
