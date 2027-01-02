// A card with a list of entries that are added, changed and deleted: aliases, headers, rewrites…

import { h } from '../core/dom.js';
import { expressionOf } from '../core/values.js';
import { badge, button, card, empty, iconButton, row } from '../ui/components.js';

/** entries: [{ name, detail, side, edit(), remove() }]. Without edit or remove, it has no such button. */
export function entriesCard({ title, text, add, onadd, entries, none }) {
	return card({ title, text, actions: button(add, onadd, { iconName: 'add' }) },
		entries.length ? entries.map((entry) => row({
			name: entry.name, detail: entry.detail,
			side: [
				entry.side,
				entry.edit && iconButton('edit', 'Edit ' + entry.name, entry.edit),
				entry.remove && iconButton('remove', 'Delete ' + entry.name, entry.remove),
			],
		})) : empty(none));
}

/** A value in a list: an expression says that it is one. Whole, in the form that changes it. */
export function valueDetail(value) {
	const source = expressionOf(value);
	return source == null ? h('code', { title: value }, value) : [badge('Expression'), h('code', { title: source }, source.replace(/\s+/g, ' '))];
}
