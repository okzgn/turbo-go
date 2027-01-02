// What the panel knows of the server. The views draw it, and the actions read again from the server what they change:
// nothing is guessed here.

import * as api from './api.js';
import { setReplacements } from './encoding.js';

const UNSAVED = 'turbo-unsaved';

export const store = {
	server: null, // readServer
	subdomains: new Map(), // Domain -> readSubdomains
	hosts: new Map(), // Name of the host -> readHost
	unsaved: sessionStorage.getItem(UNSAVED) === '1', // Changes applied that "Save configuration" hasn't written
};

const listeners = new Set();
let scheduled = false;

/** Calls listener after each change, once for all those made together. */
export function subscribe(listener) { listeners.add(listener); }

export function changed() {
	if (scheduled) { return; }
	scheduled = true;
	queueMicrotask(() => {
		scheduled = false;
		listeners.forEach((listener) => listener());
	});
}

export function setUnsaved(unsaved) {
	store.unsaved = unsaved;
	if (unsaved) { sessionStorage.setItem(UNSAVED, '1'); }
	else { sessionStorage.removeItem(UNSAVED); }
	changed();
}

// An answer that comes after that of a later question says what was true before: it is left out.
const asked = new Map();
async function latest(key, question, keep) {
	const turn = (asked.get(key) || 0) + 1;
	asked.set(key, turn);
	const answer = await question();
	if (asked.get(key) !== turn) { return; }
	keep(answer);
	changed();
}

export const loadServer = () => latest('server', api.getServer, (server) => {
	store.server = server;
	setReplacements(server.replacements.map(({ key, value }) => [key, value]));
});

export const loadSubdomains = (domain) => latest('site ' + domain, () => api.getSubdomains(domain), (subdomains) => store.subdomains.set(domain, subdomains));

export const loadHost = (host) => latest('host ' + host.name, () => api.getHost(host), (data) => store.hosts.set(host.name, data));

/** Reads again a host and the lists where its state is shown. */
export async function reloadHost(host) {
	await Promise.all([loadHost(host), loadSubdomains(host.domain), loadServer()]);
}

/** Forgets what was read of a host that is no longer there, and of its subdomains if it was a site. */
export async function forgetHost(host) {
	for (const name of store.hosts.keys()) {
		if (name === host.name || (!host.sub && name.endsWith('.' + host.domain))) { store.hosts.delete(name); }
	}
	if (host.sub) { await loadSubdomains(host.domain); }
	else {
		store.subdomains.delete(host.domain);
		await loadServer();
	}
}
