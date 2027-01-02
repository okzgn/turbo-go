// Routing of a host: rewrites and redirections, and proxies. The server has both in the same list.

import * as api from '../core/api.js';
import { asPath, asProxy, asTarget, expressionOf, isProxy, PROXY_FORMATS, proxyTakes, proxyTarget, VALUE_FORMATS } from '../core/values.js';
import { actOn } from '../ui/act.js';
import { currentPassword, openForm } from '../ui/form.js';
import { entriesCard, valueDetail } from './entries.js';

/** What the two kinds of entries say of themselves. */
const REWRITE = {
	name: 'rewrite', source: 'Address', sourceHelp: 'One that ends in / takes everything inside.', placeholder: '/old/',
	target: 'Goes to', targetHelp: 'A path of this site, or an address (https://…) to redirect to.', targetPlaceholder: '/new/{REWRITE_COMPLEMENT}', formats: VALUE_FORMATS,
};
const PROXY = {
	name: 'proxy', source: 'Endpoint', sourceHelp: 'With a / at the end, it takes everything inside. / alone is the whole site.', placeholder: '/api/',
	target: 'Backend', targetHelp: 'By its IP or localhost, the backend gets the host that the visitor asked for; by a domain, its own.', formats: PROXY_FORMATS,
};

/** Why the server asks for the current password for this entry, or '' if it doesn't. */
export function passwordReason(rewrites, source, target) {
	if (isProxy(target)) { return 'The proxy opens the backend to the visitors.'; }
	if (expressionOf(target) != null) { return 'The expression may lead to another address.'; }
	if (/^https?:\/\//i.test(target)) { return 'The redirection leads to another address.'; }
	if (proxyTakes(rewrites, source)) { return 'A proxy takes that address now.'; }
	return '';
}

function edit(host, rewrites, kind, old) {
	const entryOf = ({ source = '', target = '' }) => ({ source: asPath(source.trim()), target: kind === PROXY ? asProxy(target) : asTarget(target) });
	const reason = (values) => {
		const { source, target } = entryOf(values);
		if (old && old.source !== source && proxyTakes(rewrites, old.source)) { return 'A proxy takes the address that it had.'; }
		return values.target ? passwordReason(rewrites, source, target) : '';
	};
	return openForm({
		title: (old ? 'Change the ' : 'Add a ') + kind.name, submit: old ? 'Save' : 'Add ' + kind.name,
		fields: [
			{ name: 'source', label: kind.source, required: true, value: old?.source, placeholder: kind.placeholder, help: kind.sourceHelp },
			{ name: 'target', label: kind.target, type: 'format', formats: kind.formats, formatLabel: 'How the target is given', required: true, value: old && proxyTarget(old.target), placeholder: kind.targetPlaceholder, help: kind.targetHelp },
			{ ...currentPassword(reason), when: (values) => !!reason(values) },
		],
		action: async (values) => {
			const { source, target } = entryOf(values);
			const renamed = old && old.source !== source;
			if (!renamed || old.target !== target || !(source in rewrites)) { await actOn(host, api.setRewrite(host, source, target, values.password)); }
			if (renamed) { await actOn(host, api.deleteRewrite(host, old.source, values.password)); }
		},
	});
}

function remove(host, rewrites, kind, source) {
	return openForm({
		title: 'Delete the ' + kind.name + ' of ' + source + '?', danger: true, submit: 'Delete',
		text: kind === PROXY ? 'The visitors will no longer reach its backend there.' : proxyTakes(rewrites, source) ? 'The visitors will reach that part of the backend of a proxy.' : null,
		fields: [currentPassword('', () => proxyTakes(rewrites, source))],
		action: ({ password }) => actOn(host, api.deleteRewrite(host, source, password)),
	});
}

export function routingTab(host, { rewrites }) {
	const entries = (kind) => Object.entries(rewrites).filter(([, target]) => isProxy(target) === (kind === PROXY)).map(([source, target]) => ({
		name: source, detail: valueDetail(proxyTarget(target)),
		edit: () => edit(host, rewrites, kind, { source, target }), remove: () => remove(host, rewrites, kind, source),
	}));
	return [
		entriesCard({ title: 'Rewrites and redirects', text: 'They show another page of the site, or send the visitor to another address.', add: 'Add rewrite', onadd: () => edit(host, rewrites, REWRITE), entries: entries(REWRITE), none: 'No rewrites.' }),
		entriesCard({ title: 'Proxies', text: 'Turbo asks another program for the answer. Close the port of each backend to the network.', add: 'Add proxy', onadd: () => edit(host, rewrites, PROXY), entries: entries(PROXY), none: 'No proxies.' }),
	];
}
