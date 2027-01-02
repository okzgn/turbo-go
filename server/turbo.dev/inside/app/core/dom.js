// Building the page without a framework: h('button', { class: 'button', onclick: save }, 'Save').

/**
 * Creates an element. In props, a function under "on…" listens to that event, true is an attribute without a value,
 * false, null and undefined leave it out, and "value" is the property. The children are elements, texts or lists of them
 * (false and null are left out). Texts are never read as HTML.
 */
export function h(tag, props, ...children) {
	const element = document.createElement(tag);
	for (const [name, value] of Object.entries(props || {})) {
		if (value == null || value === false) { continue; }
		if (name.startsWith('on')) { element.addEventListener(name.slice(2), value); }
		else if (name === 'value') { element.value = value; }
		else { element.setAttribute(name, value === true ? '' : value); }
	}
	element.append(...children.flat(Infinity).filter((child) => child != null && child !== false));
	return element;
}

const FOCUSABLE = 'a, button, input, select, textarea, h1';

/** What finds again, once the page has been drawn again, the element that looks like this one: its name and its turn. */
function likenessOf(element) {
	return element.tagName + '|' + (element.id || element.getAttribute('aria-label') || element.textContent);
}

/** Draws content in container. The focus, and the place in a text being typed, stay where they were. */
export function redraw(container, ...content) {
	const active = container.contains(document.activeElement) ? document.activeElement : null;
	let likeness, turn, selection;
	if (active) {
		likeness = likenessOf(active);
		turn = [...container.querySelectorAll(FOCUSABLE)].filter((other) => likenessOf(other) === likeness).indexOf(active);
		selection = active.matches('input[type="text"], input[type="search"]') ? [active.selectionStart, active.selectionEnd] : null;
	}
	container.replaceChildren(...content.flat(Infinity).filter(Boolean));
	if (!active) { return; }
	const again = [...container.querySelectorAll(FOCUSABLE)].filter((other) => likenessOf(other) === likeness)[turn];
	if (!again) { return; }
	again.focus({ preventScroll: true });
	if (selection) { again.setSelectionRange(...selection); }
}
