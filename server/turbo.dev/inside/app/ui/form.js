// A dialog with a form: every question of an action at once, the current password among them. If the server refuses it,
// the dialog stays open with the reason and with what was written.

import { h } from '../core/dom.js';
import { ApiError } from '../core/errors.js';
import { button, iconButton } from './components.js';
import { sayProblem } from './toast.js';

let nextId = 0;

/*
 * A field: { name, label, value, help, required, placeholder, when(values), problem(value, values), type }
 *   help            a text, or a function of the values
 *   when            whether it is asked. What isn't asked isn't in the values
 *   problem         why the value can't be sent, or ''
 *   type            text (by default), password, new-password, email, datetime-local, lines, select (options: [[value,
 *                   label]]), choice (the same, with each option in sight: [[value, label, help]]), check, or format
 *                   (formats: those of core/values.js)
 * Each control below is { element, read(), write?, focus() }.
 */

function inputControl(field, id) {
	const type = { 'new-password': 'password' }[field.type] || field.type || 'text';
	const input = field.type === 'lines'
		? h('textarea', { id, class: 'input', value: field.value, placeholder: field.placeholder, spellcheck: 'false', rows: 7 })
		: h('input', {
			id, class: 'input', type, value: field.value, placeholder: field.placeholder, spellcheck: 'false', autocapitalize: 'off',
			autocomplete: { password: 'current-password', 'new-password': 'new-password', email: 'email' }[field.type] || 'off',
			disabled: field.disabled, 'aria-describedby': id + '-help',
		});
	const element = field.suffix ? h('div', { class: 'input-affixed' }, input, h('span', { class: 'input-affix' }, field.suffix)) : input;
	return { element, input, read: () => input.value, focus: () => input.select() };
}

function selectControl(field, id) {
	const input = h('select', { id, class: 'input', 'aria-describedby': id + '-help' }, field.options.map(([value, label]) => h('option', { value }, label)));
	input.value = field.value ?? field.options[0][0];
	return { element: input, input, read: () => input.value, focus: () => input.focus() };
}

function choiceControl(field, id) {
	const chosen = field.value ?? field.options[0][0];
	const radios = field.options.map(([value, label, help]) => h('label', { class: 'choice' },
		h('input', { type: 'radio', name: id, value, checked: value === chosen }),
		h('span', null, h('strong', null, label), help && h('span', { class: 'field-help' }, help))));
	const element = h('div', { class: 'choices', role: 'radiogroup', 'aria-labelledby': id + '-label' }, radios);
	return { element, group: true, read: () => element.querySelector(':checked').value, focus: () => element.querySelector(':checked').focus() };
}

function checkControl(field, id) {
	const input = h('input', { id, type: 'checkbox', checked: field.value });
	return { element: h('label', { class: 'choice', for: id }, input, h('span', null, field.label)), ownLabel: true, input, read: () => input.checked, focus: () => input.focus() };
}

/** A value with its format: the one of field.value when it opens, and another one if it is chosen. */
function formatControl(field, id) {
	const formats = [...field.formats].sort((a, b) => a.order - b.order);
	const format = (formatId) => field.formats.find((one) => one.id === formatId);
	const first = field.value ? field.formats.find((one) => one.unwrap(field.value) != null) : formats[0];
	const select = h('select', { class: 'input', 'aria-label': field.formatLabel || 'Kind of value' }, formats.map((one) => h('option', { value: one.id }, one.label)));
	select.value = first.id;
	const help = h('p', { class: 'field-help' });
	let input = null;
	const element = h('div', { class: 'field' }, select, help);
	const place = (text) => {
		const now = format(select.value);
		const next = inputControl({ ...field, type: now.lines ? 'lines' : 'text', value: text, placeholder: now.placeholder || field.placeholder }, id).input;
		if (input) { input.replaceWith(next); } else { select.after(next); }
		input = next;
		help.replaceChildren(now.help || '', now.help && now.link ? ' ' : '', now.link ? h('a', { href: now.link, target: '_blank', rel: 'noopener noreferrer' }, 'How it is written') : '');
	};
	select.addEventListener('change', () => place(input.value));
	place(first.unwrap(field.value || ''));
	return {
		element, get input() { return input; }, focus: () => input.focus(),
		read: () => (input.value ? format(select.value).wrap(input.value) : ''),
		problem: () => format(select.value).problem?.(input.value) || '',
	};
}

const CONTROLS = { select: selectControl, choice: choiceControl, check: checkControl, format: formatControl };

/** The field of the current password. label says why it is asked; when, whether it is. */
export function currentPassword(help, when) {
	return { name: 'password', label: 'Current password', type: 'password', required: true, help, when };
}

/**
 * Opens a dialog with a form, and returns whether it was accepted.
 *   title, text, fields
 *   submit   the label of its button; danger, if it deletes something
 *   action   async (values, { signal, progress }) => …, called when it is accepted. What it throws is shown in the dialog
 *   stoppable  cancelling the dialog while it works stops the action (signal). If not, the action goes on by itself
 */
export function openForm({ title, text, fields = [], submit = 'Save', danger, action, stoppable }) {
	return new Promise((resolve) => {
		const stop = new AbortController();
		const shown = fields.map((field) => {
			const id = 'field-' + (++nextId);
			const control = (CONTROLS[field.type] || inputControl)(field, id);
			const help = h('p', { class: 'field-help', id: id + '-help' });
			const problem = h('p', { class: 'field-problem', role: 'alert', hidden: true });
			const label = !control.ownLabel && h(control.group || field.type === 'check' ? 'span' : 'label', { class: 'field-label', for: control.group ? null : id, id: id + '-label' }, field.label, !field.required && field.optional !== false && !control.group && field.type !== 'select' && h('span', { class: 'field-optional' }, ' (optional)'));
			return { field, control, help, problem, element: h('div', { class: 'field' }, label, control.element, help, problem) };
		});
		const problemOfAll = h('div', { class: 'notice notice-bad', role: 'alert', hidden: true }, h('p', null));
		const progress = h('progress', { max: '1', value: 0, hidden: true, 'aria-label': 'Progress' });
		const accept = button(submit, null, { kind: danger ? 'danger' : 'primary', type: 'submit' });
		const cancel = button('Cancel', () => leave());
		const form = h('form', { class: 'dialog-form', novalidate: true, method: 'dialog' },
			h('header', { class: 'dialog-head' }, h('h2', { id: 'dialog-title' }, title), iconButton('close', 'Close', () => leave())),
			h('div', { class: 'dialog-body' }, text && h('p', { class: 'dialog-text' }, text), shown.map((one) => one.element), progress, problemOfAll),
			h('footer', { class: 'dialog-foot' }, cancel, accept));
		const dialog = h('dialog', { class: 'dialog', 'aria-labelledby': 'dialog-title' }, form);

		/** The values of the fields that are asked, and whether each one is. */
		const review = () => {
			const values = {};
			for (const one of shown) {
				one.asked = !one.field.when || one.field.when(values);
				one.element.hidden = !one.asked;
				if (one.asked) { values[one.field.name] = one.control.read(); }
			}
			for (const one of shown) {
				const help = typeof one.field.help === 'function' ? one.field.help(values) : one.field.help;
				one.help.replaceChildren(help || '');
				one.help.hidden = !help;
			}
			return values;
		};
		const mark = (one, problem) => {
			one.problem.textContent = problem;
			one.problem.hidden = !problem;
			one.control.input?.setAttribute('aria-invalid', String(!!problem));
		};
		const showProblem = (problem) => {
			problemOfAll.firstChild.textContent = problem;
			problemOfAll.hidden = !problem;
			if (problem) { problemOfAll.scrollIntoView({ block: 'nearest' }); }
		};
		const close = (accepted) => {
			dialog.close();
			dialog.remove();
			resolve(accepted);
		};
		const leave = () => {
			if (stoppable) { stop.abort(); }
			close(false);
		};

		form.addEventListener('input', () => { showProblem(''); shown.forEach((one) => mark(one, '')); review(); });
		form.addEventListener('keydown', (event) => { // In a text area, Enter is a new line
			if (event.key === 'Enter' && (event.ctrlKey || event.metaKey) && event.target.matches('textarea')) { form.requestSubmit(); }
		});
		form.addEventListener('submit', async (event) => {
			event.preventDefault();
			if (accept.disabled) { return; }
			const values = review();
			let first;
			for (const one of shown.filter((candidate) => candidate.asked)) {
				const value = values[one.field.name];
				const problem = (one.field.required && !value ? 'Fill this in' : '') || one.control.problem?.() || (one.field.problem ? one.field.problem(value, values) : '');
				mark(one, problem);
				if (problem) { first ||= one; }
			}
			if (first) { return first.control.focus(); }
			showProblem('');
			accept.disabled = true;
			accept.setAttribute('aria-busy', 'true');
			try {
				await action(values, { signal: stop.signal, progress: (part) => { progress.hidden = false; progress.value = part; } });
				if (dialog.open) { close(true); }
			} catch (error) {
				if (!(error instanceof ApiError)) { console.error(error); }
				const reason = error instanceof ApiError ? error.message : 'Unexpected error of the panel: reload the page';
				if (!dialog.open) { return stop.signal.aborted ? undefined : sayProblem(reason, title); } // It was closed meanwhile
				accept.disabled = false;
				accept.removeAttribute('aria-busy');
				progress.hidden = true;
				showProblem(reason);
				shown.find((one) => one.asked && one.field.name === 'password')?.control.focus();
			}
		});
		dialog.addEventListener('cancel', (event) => { event.preventDefault(); leave(); });

		review();
		document.body.append(dialog);
		dialog.showModal();
		const start = shown.find((one) => one.asked && !one.field.disabled);
		if (start) { start.control.focus(); } else { (danger ? cancel : accept).focus(); }
	});
}

