// The pieces of the pages. Each one is a function that returns an element, with its styles in admin/css/components.css.

import { h } from '../core/dom.js';
import { icon } from './icons.js';

/** kind: primary, danger, quiet or quiet-danger. */
export function button(label, onclick, { kind, iconName, disabled, type = 'button' } = {}) {
	return h('button', { type, class: 'button' + (kind ? ' button-' + kind : ''), onclick, disabled }, iconName && icon(iconName), label);
}

/** A button with only an icon: label is what it is called. */
export function iconButton(iconName, label, onclick) {
	return h('button', { type: 'button', class: 'button button-icon', onclick, 'aria-label': label, title: label }, icon(iconName));
}

export function linkButton(label, href, { kind, iconName } = {}) {
	return h('a', { class: 'button' + (kind ? ' button-' + kind : ''), href }, iconName && icon(iconName), label);
}

/** kind: good, warn, bad, info or none. */
export function badge(text, kind) { return h('span', { class: 'badge' + (kind ? ' badge-' + kind : '') }, text); }

/** kind: warn, bad or none. */
export function notice(text, { kind, action } = {}) {
	return h('div', { class: 'notice' + (kind ? ' notice-' + kind : '') }, h('p', null, text), action);
}

export function card({ title, text, actions, foot }, ...content) {
	return h('section', { class: 'card' },
		h('div', { class: 'card-head' }, h('div', { class: 'card-title' }, h('h2', null, title), text && h('p', null, text)), actions),
		content,
		foot && h('div', { class: 'card-foot' }, foot));
}

export function empty(text) { return h('p', { class: 'empty' }, text); }

/** A line of a list. side is what goes at its end: a state, or its actions. */
export function row({ name, detail, side, href, setting }) {
	const inside = [
		h('div', { class: 'row-main' }, h('div', { class: 'row-name' }, name), detail && h('div', { class: 'row-detail' }, detail)),
		side && h('div', { class: 'row-side' }, side),
	];
	if (href) { return h('a', { class: 'row', href }, inside, icon('next')); }
	return h('div', { class: 'row' + (setting ? ' row-setting' : '') }, inside);
}

/** A setting, with its value and what changes it. */
export const settingRow = (name, detail, ...side) => row({ name, detail, side, setting: true });

/** A setting that is on or off. onchange gets what it is to be. */
export function switchRow(name, detail, on, onchange, disabled) {
	return settingRow(name, detail, h('button', { type: 'button', class: 'switch', role: 'switch', 'aria-checked': String(on), 'aria-label': name, disabled, onclick: () => onchange(!on) }));
}

/** The title of a page. It takes the focus when the page opens (shell.js). */
export function pageHead({ title, text, above, beside, actions }) {
	return h('header', { class: 'page-head' },
		above,
		h('div', { class: 'page-title' }, h('h1', { tabindex: '-1' }, title), beside, actions && h('div', { class: 'page-actions' }, actions)),
		text && h('p', { class: 'page-text' }, text));
}
