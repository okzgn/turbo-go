// How the values of a site's entries are written: expressions, proxies and modes of the preprocessors. Only this file
// knows the marks that the server uses for them.

const EXPRESSION_MARK = '=';
const PROXY_MARK = 'proxy>';
const COMPLEMENT = '/{REWRITE_COMPLEMENT}';
const SITE_OF_TURBO = 'https://turbo-server.github.io/';

/** The source of an expression, or null if the value isn't one. */
export function expressionOf(value) { return value.startsWith(EXPRESSION_MARK) ? value.slice(1) : null; }

/** A proxy is a rewrite whose target has a mark before it. */
export function isProxy(value) { return value.slice(0, PROXY_MARK.length).toLowerCase() === PROXY_MARK; }
export function proxyTarget(value) { return isProxy(value) ? value.slice(PROXY_MARK.length) : value; }
export function asProxy(target) { return PROXY_MARK + proxyTarget(target); }

/**
 * Whether one of these rewrites ({ source: target }) is a proxy that takes source. As the server: what goes there covers
 * a part of the backend, and without it the visitors would reach that part.
 */
export function proxyTakes(rewrites, source) {
	const asked = source.toLowerCase();
	return Object.keys(rewrites).some((key) => {
		const endpoint = key.toLowerCase();
		return isProxy(rewrites[key]) && (endpoint === asked || (endpoint.endsWith('/') && (asked + '/').startsWith(endpoint)));
	});
}

/** A path as the server wants it, with its first "/". */
export function asPath(text) { return text.startsWith('/') ? text : '/' + text; }

/** The target of a rewrite as the server wants it: an address or an expression goes as it is. */
export function asTarget(text) { return expressionOf(text) != null || /^https?:\/\//i.test(text) ? text : asPath(text); }

/** An extension as the server keeps it: without its dot, in lower case. */
export function asExtension(text) { return text.trim().replace(/^\./, '').toLowerCase(); }

/** Whether the panel has a host of its own in "Where the panel answers": neither "*" nor a network. */
export function hasOwnHost(hosts) {
	return hosts.split(',').map((entry) => entry.trim()).some((entry) => entry && entry !== '*' && !entry.includes('/'));
}

/*
 * The formats of a value, among which a form lets choose (type "format" of ui/form.js):
 *   wrap(text)     what is sent for what was written
 *   unwrap(value)  what was written for a value, or null if it isn't of this format. The first one that isn't null wins
 *   problem(text)  why it can't be sent, or ''
 *   lines          it is written over several lines
 */
const EXPRESSION = {
	id: 'expression', label: 'Expression', lines: true,
	help: 'Worked out for each request.', link: SITE_OF_TURBO + '#expressions',
	wrap: (text) => EXPRESSION_MARK + text, unwrap: expressionOf,
};

const TEXT = {
	id: 'text', label: 'Text',
	wrap: (text) => text, unwrap: (value) => value,
	problem: (text) => (expressionOf(text) == null ? '' : 'A text can\'t start with "=": choose Expression, or write it as one between quotes (\'' + text.replace(/\\/g, '\\\\').replace(/'/g, '\\\'') + '\')'),
};

/** From the most particular to the most general, as unwrap is tried in this order. The form shows them by "order". */
export const VALUE_FORMATS = [{ ...EXPRESSION, order: 2 }, { ...TEXT, order: 1 }];

export const PROXY_FORMATS = [
	{ ...EXPRESSION, order: 4, help: 'It chooses the backend for each request, or who gets in.' },
	{
		id: 'keep', label: 'Keep the endpoint', order: 1, placeholder: 'http://127.0.0.1:3000',
		help: '/api/a reaches the backend as /api/a.',
		wrap: (text) => text.replace(/\/+$/, ''), unwrap: (value) => (/^(https?:\/\/[^/?#]*)?$/i.test(value) ? value : null),
		problem: (text) => (/^https?:\/\//i.test(text.trim()) && !/^https?:\/\/[^/?#]*\/*$/i.test(text.trim()) ? 'With a path, every request would ask the backend for it: write only the host, or choose Another target' : ''),
	},
	{
		id: 'strip', label: 'Remove the endpoint', order: 2, placeholder: 'http://127.0.0.1:3000',
		help: '/api/a reaches the backend as /a.',
		wrap: (text) => text.replace(/\/+$/, '') + COMPLEMENT,
		unwrap: (value) => (value.endsWith(COMPLEMENT) && /^[^=?#][^?#]*$/.test(value.slice(0, -COMPLEMENT.length)) ? value.slice(0, -COMPLEMENT.length) : null),
	},
	{
		id: 'other', label: 'Another target', order: 3, placeholder: 'http://127.0.0.1:3000/v2/{REWRITE_COMPLEMENT}',
		help: 'With keywords in its path or its query.', wrap: (text) => text, unwrap: (value) => value,
	},
];

export const PREPROCESSOR_FORMATS = [
	{
		id: 'dx', label: 'DX: a worker kept running', order: 2, link: SITE_OF_TURBO + '#preprocessor-modes',
		wrap: (text) => 'dx>' + text, unwrap: (value) => (/^dx>/i.test(value) ? value.slice(3) : null),
	},
	{
		id: 'cgi', label: 'CGI: a process for each request', order: 1,
		wrap: (text) => text, unwrap: (value) => value.replace(/^cgi>/i, ''),
	},
];
