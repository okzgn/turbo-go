// HTTPS of a host: its certificate, made by Turbo or with Certbot, and the redirection to it.

import * as api from '../core/api.js';
import { isIssuing } from '../core/certificates.js';
import { toPage } from '../core/router.js';
import { store } from '../core/store.js';
import { actOn, quickly } from '../ui/act.js';
import { badge, button, card, linkButton, notice, settingRow, switchRow } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { automaticBadge, explainAutomatic, followIfWaiting } from './certificate-state.js';
import { changeCertificateMode, createWithCertbot, deleteWithCertbot } from './certbot.js';
import { h } from '../core/dom.js';

function automaticCard(host, { automatic }) {
	followIfWaiting(host, automatic);
	const failed = automatic.state === 'failed' || automatic.state === 'ending';
	return card({ title: 'Certificate', text: 'Turbo gets it and renews it by itself, for this host and its aliases.', actions: button('Switch to manual', () => changeCertificateMode(host, false)) },
		settingRow('State', failed && 'Next try: ' + automatic.date, automaticBadge(automatic), failed && button('See why', () => explainAutomatic(host))));
}

function editEmail(host, saved) {
	return openForm({
		title: 'E-mail of the certificate',
		fields: [
			{ name: 'email', label: 'E-mail', type: 'email', value: saved, help: 'Without it, the certificate stays and Turbo no longer renews it.' },
			currentPassword('The certificate will no longer be renewed.', ({ email }) => !!saved && !email.trim()),
		],
		action: ({ email, password }) => actOn(host, api.setEmail(host, email.trim(), password)),
	});
}

function manualCard(host, settings) {
	const { accepted } = store.server.automatic;
	const issuing = isIssuing(host);
	const create = () => createWithCertbot(host, { email: settings.email, adapter: settings.adapter, problem: settings.certificateProblem });
	const state = issuing ? badge('In process', 'info') : settings.hasCertificate ? badge('Active', 'good') : badge(settings.certificateProblem ? 'Error' : 'None', settings.certificateProblem ? 'bad' : null);
	return card({
		title: 'Certificate', text: 'In the manual mode, Certbot makes it. You can also put fullchain.pem and privkey.pem in the folder of the site.',
		actions: accepted ? button('Let Turbo manage it', () => changeCertificateMode(host, true)) : linkButton('Automatic certificates', toPage('certificates')),
	},
	settings.certificateProblem && !issuing && h('div', { class: 'card-body' }, notice(settings.certificateProblem, { kind: 'bad' })),
	settingRow('State', settings.adapter && 'With the adapter ' + settings.adapter, state,
		!issuing && settings.hasCertificate && button('Delete', () => deleteWithCertbot(host, settings.https), { kind: 'quiet-danger' }),
		!issuing && !settings.hasCertificate && button('Create', create)),
	settingRow('E-mail', settings.email || 'None: Turbo doesn\'t renew the certificate', button('Change', () => editEmail(host, settings.email))));
}

function changeHTTPS(host, on, automatic) {
	if (on) { return quickly(host.name, () => actOn(host, api.setHTTPS(host, true))); }
	return openForm({
		title: 'Turn HTTPS off in ' + host.name + '?', danger: true, submit: 'Turn off', text: 'Its visitors will no longer be sent to HTTPS' + (automatic ? '.' : ', and its certificate stops being used.'),
		fields: [currentPassword()], action: ({ password }) => actOn(host, api.setHTTPS(host, false, password)),
	});
}

export function httpsTab(host, { settings }) {
	return [
		settings.automatic.on ? automaticCard(host, settings) : manualCard(host, settings),
		card({ title: 'Visitors' }, switchRow('Send visitors to HTTPS', settings.automatic.on ? 'Who comes by HTTP is redirected once there is a certificate.' : 'It puts the certificate in use and redirects who comes by HTTP.', settings.https, (on) => changeHTTPS(host, on, settings.automatic.on))),
	];
}
