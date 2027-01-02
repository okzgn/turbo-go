// What is around every page: the menu, the notices and the button that saves the configuration.

import * as api from '../core/api.js';
import { h, redraw } from '../core/dom.js';
import { currentRoute, toPage } from '../core/router.js';
import { loadServer, setUnsaved, store, subscribe } from '../core/store.js';
import { act } from '../ui/act.js';
import { button, iconButton, linkButton, notice } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { icon } from '../ui/icons.js';
import { toastRegion } from '../ui/toast.js';
import { certificatesView } from './certificates.js';
import { deniedView } from './denied.js';
import { limitsView } from './limits.js';
import { panelView } from './panel.js';
import { replacementsView } from './replacements.js';
import { responsesView } from './responses.js';
import { siteView } from './site.js';
import { sitesView } from './sites.js';

/** The pages, in the order of the menu: to add one, add it here. draw(route) returns its content. */
const PAGES = [
	{ id: 'sites', label: 'Sites', draw: (route) => (route.host ? siteView(route) : sitesView()) },
	{ id: 'certificates', label: 'Certificates', draw: certificatesView },
	{ id: 'limits', label: 'Limits and times', draw: limitsView },
	{ id: 'denied', label: 'Denied IPs', draw: deniedView },
	{ id: 'responses', label: 'Error pages', draw: responsesView },
	{ id: 'replacements', label: 'Replacements', draw: replacementsView },
	{ id: 'panel', label: 'Access and folders', draw: panelView },
];

async function saveConfiguration() {
	const done = { after: async () => setUnsaved(false), unsaved: false };
	let newer = '';
	await openForm({
		title: 'Save the configuration',
		text: 'The changes are already in use. Saving writes them in turbo.config, so that they are still there when Turbo starts again.',
		fields: [currentPassword()],
		action: async ({ password }) => {
			try { await act(api.saveConfiguration(password), done); }
			catch (error) { // A turbo.config of a later version is only overwritten after confirming it
				if (!error.message.includes('a=overwrite')) { throw error; }
				newer = error.message;
			}
		},
	});
	if (!newer) { return; }
	await openForm({
		title: 'Overwrite a newer configuration?', text: newer, submit: 'Overwrite', danger: true, fields: [currentPassword()],
		action: ({ password }) => act(api.saveConfiguration(password, true), done),
	});
}

async function signOut() {
	try { await api.signOut(); }
	finally { location.reload(); } // Whatever the answer
}

/** What stays at the top until it is solved. */
function notices({ panel, automatic }) {
	return [
		panel.defaultPassword && notice('The panel has the default password (Admin), which only signs in from this machine.', { kind: 'warn', action: linkButton('Change it', toPage('panel')) }),
		panel.isolationNotice && notice(panel.isolationNotice, { kind: 'warn' }),
		!automatic.accepted && !automatic.chosen && automatic.possible && notice('Turbo can get and renew the HTTPS certificates of the sites by itself.', { action: linkButton('Choose how', toPage('certificates')) }),
	];
}

function menu(route) {
	return [
		h('div', { class: 'brand' }, h('img', { src: '/admin:i.png', alt: '' }), h('strong', null, 'Turbo')),
		h('nav', { 'aria-label': 'Panel' }, PAGES.map((page) => h('a', { class: 'menu-item', href: toPage(page.id), 'aria-current': page.id === route.page ? 'page' : null }, icon(page.id), page.label))),
		h('div', { class: 'menu-foot' },
			h('a', { class: 'menu-item', href: 'https://okzgn.com', target: '_blank', rel: 'noopener noreferrer' }, icon('help'), 'Help'),
			h('button', { type: 'button', class: 'menu-item', onclick: signOut }, icon('signOut'), 'Sign out')),
	];
}

export function startShell(container) {
	const side = h('aside', { class: 'side', id: 'menu' });
	const top = h('div', { class: 'top' });
	const notes = h('div', { class: 'notes' });
	const page = h('div', { class: 'page' });
	const main = h('main', null, top, notes, page);
	const veil = h('div', { class: 'veil', onclick: () => openMenu(false) });
	const openMenu = (open) => {
		container.classList.toggle('menu-open', open);
		if (open) { side.querySelector('a').focus(); }
	};
	container.append(side, veil, main, toastRegion());
	side.addEventListener('click', (event) => { if (event.target.closest('a')) { openMenu(false); } });
	side.addEventListener('keydown', (event) => { if (event.key === 'Escape') { openMenu(false); main.querySelector('.menu-button').focus(); } });

	const menuButton = iconButton('menu', 'Menu', () => openMenu(true));
	menuButton.classList.add('menu-button');
	let problem = '';

	const draw = () => {
		const route = currentRoute();
		const chosen = PAGES.find(({ id }) => id === route.page) || PAGES[0];
		redraw(side, menu({ ...route, page: chosen.id }));
		redraw(top, menuButton,
			h('p', { class: 'top-state' }, store.unsaved && 'Changes in use, not saved'),
			button('Save configuration', saveConfiguration, { kind: store.unsaved ? 'primary' : null, iconName: 'save' }));
		if (!store.server) {
			redraw(page, problem ? notice(problem, { kind: 'bad', action: button('Try again', start) }) : h('p', { class: 'loading', role: 'status' }, 'Loading…'));
			return;
		}
		redraw(notes, notices(store.server));
		redraw(page, chosen.draw(route));
		document.title = (page.querySelector('h1')?.textContent || chosen.label) + ' | Turbo';
	};
	const start = async () => {
		problem = '';
		draw();
		try { await loadServer(); }
		catch (error) { problem = error.message; draw(); }
	};

	subscribe(draw);
	window.addEventListener('hashchange', () => {
		draw();
		window.scrollTo(0, 0);
		page.querySelector('.tabs [aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'center' }); // On a phone, not all of them fit
		if (!document.querySelector('.tabs a:focus')) { page.querySelector('h1')?.focus({ preventScroll: true }); }
	});
	start();
}
