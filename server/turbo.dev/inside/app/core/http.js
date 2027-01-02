// How the panel speaks to the server. Only api.js uses it.

import { ApiError } from './errors.js';

const PANEL = '/admin:inside:';
const ANSWER_TIME = 30000;
const STALL_TIME = 30000; // An upload without a byte going out
const AFTER_UPLOAD_TIME = 300000; // And without an answer once it has gone

const plural = (count, one) => count + ' ' + one + (count === 1 ? '' : 's');

/** The text of an answer, or an ApiError with the reason. header(name) reads one of its headers. */
function read(status, text, header) {
	if (header('X-Turbo-Login') === 'required') { // The session ended
		setTimeout(() => location.assign('/admin:'), 1500);
		throw new ApiError(status === 400 && text && !text.includes('<') ? text : 'The session has ended: sign in again', 401);
	}
	if (status === 429 || status === 503) {
		const seconds = Math.max(1, Number(header('Retry-After')) || 1);
		throw new ApiError((status === 429 ? 'Too many requests or failed attempts' : 'Server busy') + ': wait ' + plural(seconds, 'second'), status);
	}
	if (status >= 300 || !text) { throw new ApiError(text || 'Error ' + status + ': try again', status); }
	return text;
}

// Once a certificate covers the panel's host, the server sends HTTP to HTTPS, which the request of an http: page can't
// follow: it fails as if there were no network. If that is why, and only then, the page reloads.
async function moveToHTTPS() {
	if (location.protocol !== 'http:') { return; }
	try {
		const answer = await fetch(location.href, { redirect: 'manual', cache: 'no-store' });
		if (answer.type === 'opaqueredirect') { setTimeout(() => location.reload(), 1500); }
	} catch { /* There is no network */ }
}

/**
 * Sends an action, always in the body of a POST: turbo.visits records the URLs, and there may be a password. Returns
 * { message, waiting }: waiting, if the server is still at it (202).
 */
export async function send(action, parameters = {}, { base = PANEL, timeout = ANSWER_TIME } = {}) {
	let response, text;
	try {
		response = await fetch(base + action, { method: 'POST', body: new URLSearchParams(parameters), signal: AbortSignal.timeout(timeout) });
		text = await response.text();
	} catch (error) {
		if (error.name === 'TimeoutError') { throw new ApiError('No response in ' + timeout / 1000 + ' seconds: try again', 408); }
		moveToHTTPS();
		throw new ApiError('Network error: try again', 0);
	}
	const message = read(response.status, text, (name) => response.headers.get(name));
	if (response.status !== 202) { return { message, waiting: false }; }
	try { return { message: JSON.parse(message).message, waiting: true }; }
	catch { return { message, waiting: true }; }
}

/** Asks for data. It changes nothing, so it is asked once more if it fails. */
export async function query(action, parameters) {
	let answer;
	try { answer = await send(action, parameters); }
	catch (error) {
		if (error.status === 401 || error.status === 429 || error.status === 400) { throw error; }
		answer = await send(action, parameters);
	}
	try { return JSON.parse(answer.message); }
	catch { throw new ApiError('Invalid content from the server: reload the page', 0); }
}

/**
 * Sends files: fetch doesn't tell how much has gone. There is no time for it as a whole, only for being stopped.
 * progress(fraction) is called as they go, and signal cancels it.
 */
export function upload(action, parameters, body, { progress, signal }) {
	return new Promise((resolve, reject) => {
		const request = new XMLHttpRequest();
		let timer, stalled = 0;
		const watch = (time) => {
			clearTimeout(timer);
			timer = setTimeout(() => { stalled = time; request.abort(); }, time);
		};
		request.upload.onprogress = (event) => { watch(STALL_TIME); progress(event.lengthComputable ? event.loaded / event.total : 0); };
		request.upload.onload = () => { watch(AFTER_UPLOAD_TIME); progress(1); };
		request.onloadend = () => clearTimeout(timer);
		request.onerror = () => { moveToHTTPS(); reject(new ApiError('Network error: try again', 0)); };
		request.onabort = () => reject(new ApiError(stalled ? 'The upload stopped for ' + stalled / 1000 + ' seconds: try again' : 'Upload cancelled', 499));
		request.onload = () => {
			try { resolve({ message: read(request.status, request.responseText, (name) => request.getResponseHeader(name)), waiting: false }); }
			catch (error) { reject(error); }
		};
		signal?.addEventListener('abort', () => request.abort());
		request.open('POST', PANEL + action + '?' + new URLSearchParams(parameters));
		request.send(body);
		watch(STALL_TIME);
	});
}
