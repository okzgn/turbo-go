// The certificates made with Certbot, in the manual mode: of a host or, with null, of the panel.

import * as api from '../core/api.js';
import { followCertbot, isIssuing, issue } from '../core/certificates.js';
import { changed, setUnsaved } from '../core/store.js';
import { act } from '../ui/act.js';
import { currentPassword, openForm } from '../ui/form.js';
import { say, sayProblem } from '../ui/toast.js';
import { ownerOf, reloadCertificate } from './certificate-state.js';

/** Follows the certificate that Certbot is issuing until it ends. */
export function followIssue(host) {
	if (isIssuing(host)) { return; }
	followCertbot(host, (message, failed) => {
		(failed ? sayProblem : say)(message, ownerOf(host));
		reloadCertificate(host).catch((error) => sayProblem(error.message, ownerOf(host)));
	});
	changed();
}

/** Asks for what Certbot needs and for the certificate. saved has the email, the adapter and the problem of before. */
export function createWithCertbot(host, saved) {
	return openForm({
		title: 'Create the certificate of ' + (host ? host.name : 'the panel'),
		text: host ? null : 'It is for the host names of "Where the panel answers".',
		submit: 'Create',
		fields: [
			{ name: 'email', label: 'E-mail', type: 'email', value: saved.email, required: true, help: 'For the notices of the certificate authority. With it, Turbo renews the certificate.' },
			{ name: 'adapter', label: 'DNS adapter of Certbot', value: saved.adapter, placeholder: 'dns-route53', help: 'Empty, the domain is proved over HTTP. A wildcard needs one.' },
			currentPassword('Another adapter changes how the certificate is renewed.', (values) => values.adapter !== saved.adapter),
		],
		action: async ({ email, adapter, password }) => {
			if (host && !adapter && saved.adapter) { await api.setAdapter(host, '', password); } // Here, an empty one is ignored when creating
			try {
				const answer = await issue(host, { email, adapter, password }, saved.problem);
				say(answer.message, ownerOf(host));
				if (answer.waiting) { followIssue(host); }
			} finally { // The e-mail and the adapter are saved even if it then fails
				setUnsaved(true);
				reloadCertificate(host).catch(() => {});
			}
		},
	});
}

/** inUse: the host is served with it, so it may be wanted to go on until there is another one. */
export function deleteWithCertbot(host, inUse) {
	return openForm({
		title: 'Delete the certificate of ' + (host ? host.name : 'the panel') + '?', danger: true, submit: 'Delete',
		text: host ? null : 'The panel is left without HTTPS: its password would travel in clear text.',
		fields: [
			{
				name: 'keep', label: 'The one in use', type: 'choice', when: () => !!host && inUse, options: [
					['keep', 'Keep using it for now', 'Until another one is installed or Turbo restarts.'],
					['stop', 'Stop using it right away', 'The site is left without HTTPS until there is another one.'],
				],
			},
			currentPassword(),
		],
		action: ({ keep, password }) => act(host ? api.deleteCertificate(host, keep === 'stop', password) : api.deletePanelCertificate(password), { title: ownerOf(host), after: () => reloadCertificate(host) }),
	});
}

/** Changes who gets the certificate of a host, or of the panel: Turbo or Certbot. */
export function changeCertificateMode(host, toAutomatic) {
	const title = ownerOf(host);
	const change = (password) => act(api.setCertificateMode(host, toAutomatic ? 'auto' : 'manual', password), { title, after: () => reloadCertificate(host) });
	if (toAutomatic) {
		return openForm({
			title: 'Let Turbo get and renew this certificate?', submit: 'Turn on',
			text: title + ': the one in use stays until it is due for renewal.', action: () => change(),
		});
	}
	return openForm({
		title: 'Get this certificate by hand?', submit: 'Switch to manual',
		text: title + ': the one in use stays until it expires' + (host ? ', if its visitors are sent to HTTPS' : '') + '. From then on it is renewed with Certbot, which needs an e-mail' + (host ? ' and covers neither the aliases of the site nor its www' : '') + '.',
		fields: [currentPassword()], action: ({ password }) => change(password),
	});
}
