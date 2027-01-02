// The character replacements. Some characters travel replaced by a token in the names and values of a site's entries
// (API_SPECIFICATION.md, 2). The server undoes them: a text that it would read as another one can't be sent.

import { ApiError } from './errors.js';

let tokens = new Map(); // Character(s) -> token

const escaped = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const anyOf = (texts) => new RegExp([...texts].sort((a, b) => b.length - a.length).map(escaped).join('|'), 'g');

/** Sets the replacements in use: [[characters, token], …]. */
export function setReplacements(pairs) { tokens = new Map(pairs); }

/** What the server reads when it gets this text. */
export function decode(text) {
	if (!tokens.size) { return text; }
	const characters = new Map([...tokens].map(([from, to]) => [to, from]));
	return text.replace(anyOf(characters.keys()), (token) => characters.get(token));
}

/** The text with its replacements made. Throws an ApiError if the server would read another one. */
export function encode(text) {
	const sent = tokens.size ? text.replace(anyOf(tokens.keys()), (found) => tokens.get(found)) : text;
	const received = decode(sent);
	if (received !== text) {
		throw new ApiError('Not sent "' + text + '": with the character replacements the server would read "' + received + '". Change the text or the replacements', 400);
	}
	return sent;
}
