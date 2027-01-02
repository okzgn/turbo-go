// Following the certificates that are being issued, until it is known how they end.

import * as api from './api.js';
import { ApiError } from './errors.js';

const EVERY = 5000;
const AT_MOST = 132; // 11 minutes

const following = new Set();

/**
 * Asks with question() every 5 seconds until the server is no longer waiting, and then calls done(message, failed). key
 * says what it is of: what is already followed isn't followed twice.
 */
function follow(key, question, done) {
	if (following.has(key)) { return; }
	following.add(key);
	const ask = async (times) => {
		let message, failed = false;
		try {
			const answer = await question();
			if (answer.waiting && times < AT_MOST) { return setTimeout(ask, EVERY, times + 1); }
			failed = answer.waiting;
			message = failed ? 'The certificate is still in process after 11 minutes: check again later' : answer.message;
		} catch (error) {
			if (!(error instanceof ApiError)) { throw error; }
			if ((error.status === 0 || error.status === 408 || error.status === 429 || error.status === 503) && times < AT_MOST) { return setTimeout(ask, EVERY, times + 1); }
			message = error.message;
			failed = true;
		}
		following.delete(key);
		done(message, failed);
	};
	setTimeout(ask, EVERY, 1);
}

const keyOf = (kind, host) => kind + ' ' + (host ? host.name : '');

/** Whether the certificate of Certbot of host (null: of the panel) is being followed. */
export const isIssuing = (host) => following.has(keyOf('certbot', host));

export const followCertbot = (host, done) => follow(keyOf('certbot', host), () => (host ? api.issueCertificate(host) : api.issuePanelCertificate()), done);
export const followAutomatic = (host, done) => follow(keyOf('automatic', host), () => api.askCertificate(host, false), done);

/** Asks Certbot for the certificate of host. The server first answers, once, why the last attempt failed: that isn't the answer to this one. */
export async function issue(host, details, previousProblem) {
	const ask = () => (host ? api.issueCertificate(host, details) : api.issuePanelCertificate(details));
	try { return await ask(); }
	catch (error) {
		if (!previousProblem || error.message !== previousProblem) { throw error; }
		return ask();
	}
}
