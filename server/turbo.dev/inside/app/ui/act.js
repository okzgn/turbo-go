// What every action of the panel does once the server answers: say it, note that it isn't saved, and read again what has
// changed.

import { ApiError } from '../core/errors.js';
import { loadServer, reloadHost, setUnsaved } from '../core/store.js';
import { say, sayProblem } from './toast.js';

/**
 * Waits for request, an action of api.js, and shows its message. after() then reads what has changed. Returns the
 * answer; what it throws is for who called it (a dialog shows it).
 */
export async function act(request, { title, after = loadServer, unsaved = true } = {}) {
	const answer = await request;
	say(answer.message, title);
	if (unsaved) { setUnsaved(true); }
	try { await after(); }
	catch (error) { sayProblem('Done, but the page couldn\'t be brought up to date: ' + error.message, title); }
	return answer;
}

/** An action of a host: its message says of which one. */
export const actOn = (host, request) => act(request, { title: host.name, after: () => reloadHost(host) });

/** An action without a dialog: what fails goes in a message. */
export async function quickly(title, action) {
	try { return await action(); }
	catch (error) {
		if (!(error instanceof ApiError)) { throw error; }
		sayProblem(error.message, title);
	}
}
