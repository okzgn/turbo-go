// Files of a host: uploading them, and how they are served.

import * as api from '../core/api.js';
import { h } from '../core/dom.js';
import { ApiError } from '../core/errors.js';
import { formatBytes } from '../core/format.js';
import { store } from '../core/store.js';
import { asExtension } from '../core/values.js';
import { act, actOn, quickly } from '../ui/act.js';
import { button, card, switchRow } from '../ui/components.js';
import { currentPassword, openForm } from '../ui/form.js';
import { entriesCard } from './entries.js';

const BYTES_PER_FILE = 600; // What each one takes in the body besides its content

/**
 * Why an upload failed. Over HTTP/1, a browser that is still sending the files finds the connection cut, and not the
 * answer: what limit it may be is said here.
 */
export function uploadProblem(error, bytes, { MBB, RT }) {
	if (error.status === 413 || (error.status === 0 && bytes > Number(MBB))) {
		return new ApiError('The files exceed the "Max. body size" (' + formatBytes(MBB) + '), which also counts about 600 bytes per file: raise it in "Limits and times" to upload them. Nothing was changed', 413);
	}
	if (error.status === 0 && parseFloat(RT)) {
		return new ApiError(error.message + '. An upload that takes longer than "Total request read" (' + RT + ') is cut: raise it for a larger one, or a slower connection', 0);
	}
	return error;
}

function confirmUpload(host, files) {
	const { values } = store.server;
	const bytes = files.reduce((sum, file) => sum + file.size + BYTES_PER_FILE, 0);
	const tooLarge = bytes > Number(values.MBB);
	return openForm({
		title: 'Replace the files of ' + host.name + '?', danger: true, submit: 'Replace files', stoppable: true,
		text: files.length + (files.length === 1 ? ' file, ' : ' files, ') + formatBytes(bytes) + '. They replace everything that the site has now, also what its scripts kept in their writable folders.' +
			(tooLarge ? '\n\nThey exceed the "Max. body size" (' + formatBytes(values.MBB) + '): raise it first in "Limits and times".' : ''),
		fields: [currentPassword()],
		action: async ({ password }, { signal, progress }) => {
			const body = new FormData();
			body.append('b', password); // Before the files: the server checks it before it reads them
			files.forEach((file) => body.append('f', file, file.webkitRelativePath || file.name));
			try { await act(api.uploadFiles(host, body, { signal, progress }), { title: host.name, unsaved: false }); }
			catch (error) { throw error instanceof ApiError ? uploadProblem(error, bytes, values) : error; }
		},
	});
}

function uploadCard(host) {
	const input = h('input', { type: 'file', multiple: true, webkitdirectory: true, hidden: true, onchange: () => {
		const files = [...input.files];
		input.value = ''; // So that the same folder can be chosen again
		if (files.length) { confirmUpload(host, files); }
	} });
	return card({ title: 'Upload', text: 'Choose a folder of your computer: its content replaces the files of the site.', actions: [button('Choose folder', () => input.click(), { iconName: 'upload' }), input] });
}

function indexesCard(host, indexes) {
	return entriesCard({
		title: 'Index files', text: 'What is served for a folder, in this order: the first one that is there.', add: 'Add index', none: 'No index files.',
		onadd: () => openForm({ title: 'Add an index file', submit: 'Add index', fields: [{ name: 'file', label: 'File name', required: true, placeholder: 'index.html' }], action: ({ file }) => actOn(host, api.addIndex(host, file.trim())) }),
		entries: indexes.map((file) => ({ name: file, remove: () => openForm({ title: 'Delete the index ' + file + '?', text: 'The file stays: it is no longer served for its folder.', danger: true, submit: 'Delete', action: () => actOn(host, api.deleteIndex(host, file)) }) })),
	});
}

function editMIME(host, old) {
	return openForm({
		title: old ? 'Change the MIME type' : 'Add a MIME type', submit: old ? 'Save' : 'Add MIME type',
		fields: [
			{ name: 'extension', label: 'Extension', value: old?.extension, placeholder: 'webmanifest', help: 'Empty: the files without an extension.', optional: false },
			{ name: 'type', label: 'MIME type', required: true, value: old?.type, placeholder: 'application/manifest+json' },
			currentPassword('A MIME type decides how browsers take the files.'),
		],
		action: async ({ extension, type, password }) => {
			const wanted = asExtension(extension);
			await actOn(host, api.setMIME(host, wanted, type.trim(), password));
			if (old && old.extension !== wanted) { await actOn(host, api.deleteMIME(host, old.extension, password)); }
		},
	});
}

function mimesCard(host, mimes) {
	return entriesCard({
		title: 'MIME types', text: 'For the extensions that Turbo doesn\'t know, or to change theirs.', add: 'Add MIME type', onadd: () => editMIME(host), none: 'None added: the usual ones are used.',
		entries: Object.entries(mimes).map(([extension, type]) => ({
			name: extension ? '.' + extension : 'Without an extension', detail: h('code', null, type), edit: () => editMIME(host, { extension, type }),
			remove: () => openForm({ title: 'Delete the MIME type of ' + (extension ? '.' + extension : 'the files without an extension') + '?', danger: true, submit: 'Delete', fields: [currentPassword()], action: ({ password }) => actOn(host, api.deleteMIME(host, extension, password)) }),
		})),
	});
}

export function filesTab(host, { settings, indexes, mimes }) {
	return [
		uploadCard(host),
		indexesCard(host, indexes),
		mimesCard(host, mimes),
		card({ title: 'Compression' }, switchRow('Serve precompressed files', 'site.css.br or site.css.gz in the place of site.css, to the browsers that accept them.', settings.precompressed, (on) => quickly(host.name, () => actOn(host, api.setPrecompressed(host, on))))),
	];
}
