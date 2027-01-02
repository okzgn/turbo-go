// How a certificate is, in the words and the colours that every page uses for it.

import * as api from '../core/api.js';
import { followAutomatic } from '../core/certificates.js';
import { hasHTTPS } from '../core/model.js';
import { loadServer, reloadHost } from '../core/store.js';
import { act } from '../ui/act.js';
import { badge } from '../ui/components.js';
import { openForm } from '../ui/form.js';
import { say, sayProblem } from '../ui/toast.js';

const isWaiting = (state) => state === 'working' || state === 'waiting';

/** The badge of an automatic certificate ({ state, date }). */
export function automaticBadge({ state, date }) {
	if (state === 'active') { return badge('Valid until ' + date, 'good'); }
	if (isWaiting(state)) { return badge('In process', 'info'); }
	return badge(state === 'ending' ? 'Ends soon, not renewed' : 'Certificate error', 'bad');
}

/** The badge of a host in a list: whether it is reached by HTTPS and, in the automatic mode, what is wrong. */
export function httpsBadge(settings) {
	if (!settings) { return badge('No files of its own'); }
	const { automatic } = settings;
	if (automatic.on && automatic.state !== 'active') {
		return [automatic.covers && badge('HTTPS', 'good'), automaticBadge(automatic)];
	}
	if (!automatic.on && settings.certificateProblem) { return [hasHTTPS(settings) && badge('HTTPS', 'good'), badge('Certificate error', 'bad')]; }
	return hasHTTPS(settings) ? badge('HTTPS', 'good') : badge('HTTP only');
}

/** What is read again when the certificate of a host (null: of the panel) changes. */
export const reloadCertificate = (host) => (host ? reloadHost(host) : loadServer());
export const ownerOf = (host) => (host ? host.name : 'The panel');

/** Called when an automatic certificate is drawn: while it is being asked for, it is followed until it is known. */
export function followIfWaiting(host, { state }) {
	if (!isWaiting(state)) { return; }
	followAutomatic(host, (message, failed) => {
		(failed ? sayProblem : say)(message, ownerOf(host));
		reloadCertificate(host).catch((error) => sayProblem(error.message, ownerOf(host)));
	});
}

/** Says why an automatic certificate failed, and lets ask for it again now. */
export async function explainAutomatic(host) {
	const done = { title: ownerOf(host), after: () => reloadCertificate(host), unsaved: false };
	let reason;
	try { return await act(api.askCertificate(host, false), done); } // It has been solved since
	catch (error) { reason = error.message; }
	await openForm({
		title: 'The certificate couldn\'t be obtained', text: reason, submit: 'Try again now',
		action: () => act(api.askCertificate(host, true), done),
	});
}
