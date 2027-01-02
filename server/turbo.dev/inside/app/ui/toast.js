// The messages of the server, at the bottom of the page.

import { h } from '../core/dom.js';
import { iconButton } from './components.js';

const STAYS = 8000;

let region;

/** It has to be in the page before its first message, or a screen reader wouldn't say it. */
export function toastRegion() { return (region = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite', popover: 'manual' })); }

function show(text, { title, bad, lasts }) {
	const toast = h('div', { class: 'toast' + (bad ? ' toast-bad' : '') },
		h('p', null, title && !text.startsWith(title + ':') && h('strong', null, title + ': '), text),
		iconButton('close', 'Close the message', () => close()));
	const close = () => {
		toast.remove();
		if (!region.childElementCount) { region.hidePopover?.(); }
	};
	for (const old of [...region.children]) { // What failed is over with the next thing that is known of the same site
		if (!old.dataset.lasts || (old.dataset.title === String(title) && (lasts || old.matches('.toast-bad')))) { old.remove(); }
	}
	toast.dataset.title = title;
	if (lasts) { toast.dataset.lasts = 'yes'; }
	region.append(toast);
	// Shown again, it goes over a dialog that has been opened since
	region.hidePopover?.();
	region.showPopover?.();
	if (!lasts) { setTimeout(close, STAYS); }
}

/** What an upload left out stays until it is closed: it may come minutes later, with someone looking at something else. */
export function hasToStay(text) { return / Discarded: /.test(text); }

/** What has been done. */
export function say(text, title) { show(text, { title, lasts: hasToStay(text) }); }

/** What failed, which stays until it is closed. */
export function sayProblem(text, title) { show(text, { title, bad: true, lasts: true }); }
