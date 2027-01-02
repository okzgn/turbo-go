// Certificates: whether Turbo gets those of every site, and that of the panel.

import * as api from '../core/api.js';
import { isIssuing } from '../core/certificates.js';
import { h } from '../core/dom.js';
import { loadServer, store } from '../core/store.js';
import { hasOwnHost } from '../core/values.js';
import { act } from '../ui/act.js';
import { badge, button, card, empty, pageHead, settingRow } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { automaticBadge, explainAutomatic, followIfWaiting } from './certificate-state.js';
import { changeCertificateMode, createWithCertbot, deleteWithCertbot, followIssue } from './certbot.js';

/** What is known of each host may change with the mode of all of them: it is read again when it is opened. */
function forgetHosts() {
	store.hosts.clear();
	store.subdomains.clear();
}

function chooseMode({ accepted, byDefault, chosen, email, terms }, panelEmail) {
	const now = accepted ? (byDefault ? 'auto' : 'some') : chosen ? 'manual' : 'auto';
	return openForm({
		title: 'How the certificates are made',
		fields: [
			{
				name: 'mode', label: 'Mode', type: 'choice', value: now, options: [
					['auto', 'Turbo, for every site', 'It gets and renews them. Those with a DNS adapter or a wildcard stay manual.'],
					['some', 'Turbo, only for the sites that you choose', 'You turn it on in the HTTPS tab of each site.'],
					['manual', 'By hand, with Certbot', 'You create each one. Certbot doesn\'t cover the aliases.'],
				],
			},
			{ name: 'email', label: 'E-mail for the certificate authority', type: 'email', value: email || panelEmail, when: ({ mode }) => mode !== 'manual' },
			{ name: 'terms', label: h('span', null, 'I accept the ', h('a', { href: terms, target: '_blank', rel: 'noopener noreferrer' }, 'terms of the certificate authority')), type: 'check', value: accepted, when: ({ mode }) => mode !== 'manual', problem: (value) => (value ? '' : 'They have to be accepted') },
			currentPassword(({ mode }) => (mode === 'manual' ? 'The certificates in use stay until they expire, in the sites that send their visitors to HTTPS.' : 'The certificates in use stay until they are due for renewal. What was chosen for each site is forgotten.' + (mode === 'auto' ? ' The names of the sites will be public, in the certificate logs, and ports 80 and 443 have to be reachable from the Internet.' : ''))),
		],
		action: ({ mode, email: typed, password }) => act(
			api.setAutomatic(mode === 'manual' ? { mode: 'manual', password } : { mode: mode === 'auto' ? 'auto' : 'manual', email: typed.trim(), accepted: true, password }),
			{ after: async () => { forgetHosts(); await loadServer(); } }),
	});
}

const changeEmail = (email) => openForm({
	title: 'E-mail for the certificate authority',
	fields: [{ name: 'email', label: 'E-mail', type: 'email', value: email }, currentPassword()],
	action: (values) => act(api.setAutomatic({ mode: '', email: values.email.trim(), password: values.password })),
});

function sitesCard(automatic, panelEmail) {
	const [state, detail] = !automatic.accepted ? [badge('By hand'), 'You create each one with Certbot.']
		: automatic.byDefault ? [badge('Automatic', 'good'), 'Turbo gets and renews them.']
		: [badge('In some sites', 'info'), 'Turbo gets those of the sites that you choose.'];
	return card({ title: 'Certificates of the sites', text: 'HTTPS needs one for each name.' },
		settingRow('Mode', detail, state, button('Change', () => chooseMode(automatic, panelEmail))),
		automatic.accepted && settingRow('E-mail for the certificate authority', automatic.email || 'None', button('Change', () => changeEmail(automatic.email))));
}

function panelCard({ hosts, certificate, automatic }, accepted) {
	const text = 'With it, the password of the panel doesn\'t travel in clear text.';
	if (!hasOwnHost(hosts)) { return card({ title: 'Certificate of the panel', text }, empty('The panel needs a host of its own first: set it in "Access and folders".')); }
	if (automatic.on) {
		followIfWaiting(null, automatic);
		const failed = automatic.state === 'failed' || automatic.state === 'ending';
		return card({ title: 'Certificate of the panel', text, actions: button('Switch to manual', () => changeCertificateMode(null, false)) },
			settingRow('State', failed ? 'Next try: ' + automatic.date : 'Turbo gets it and renews it.', automaticBadge(automatic), failed && button('See why', () => explainAutomatic(null))));
	}
	if (certificate.working) { followIssue(null); }
	const issuing = certificate.working || isIssuing(null);
	return card({ title: 'Certificate of the panel', text, actions: accepted && button('Let Turbo manage it', () => changeCertificateMode(null, true)) },
		settingRow('State', certificate.adapter ? 'With the adapter ' + certificate.adapter : 'Made with Certbot.', issuing ? badge('In process', 'info') : certificate.active ? badge('Active', 'good') : badge('None'),
			!issuing && (certificate.active ? button('Delete', () => deleteWithCertbot(null), { kind: 'quiet-danger' }) : button('Create', () => createWithCertbot(null, { email: certificate.email, adapter: certificate.adapter })))));
}

export function certificatesView() {
	const { automatic, panel } = store.server;
	return [pageHead({ title: 'Certificates' }), sitesCard(automatic, panel.certificate.email), panelCard(panel, automatic.accepted)];
}
