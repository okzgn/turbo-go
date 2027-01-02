// The address of each page: #/sites/example.com/blog/headers. "@" stands for the site itself, as in its folder.

import { hostOf } from './model.js';

const ROOT = '@';

export const toPage = (page) => '#/' + page;
export const toHost = (host, tab) => '#/sites/' + encodeURIComponent(host.domain) + '/' + (host.sub ? encodeURIComponent(host.sub) : ROOT) + (tab ? '/' + tab : '');

/** What an address asks for: { page, host, tab }. */
export function parseRoute(hash) {
	let parts;
	try { parts = hash.replace(/^#?\/?/, '').split('/').filter(Boolean).map(decodeURIComponent); }
	catch { parts = []; }
	const [page = 'sites', domain, sub = ROOT, tab = ''] = parts;
	if (page !== 'sites' || !domain) { return { page, host: null, tab: '' }; }
	return { page, host: hostOf(domain, sub === ROOT ? '' : sub), tab };
}

export const currentRoute = () => parseRoute(location.hash);

export function go(address) { location.hash = address; }
