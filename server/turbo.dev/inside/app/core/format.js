// Sizes and dates, as they are read.

const UNITS = ['bytes', 'KiB', 'MiB', 'GiB'];

export function formatBytes(bytes) {
	let value = Number(bytes), unit = 0;
	while (value >= 1024 && unit < UNITS.length - 1) { value /= 1024; unit++; }
	return (unit ? Number(value.toFixed(1)) : value) + ' ' + UNITS[unit];
}

/** A UNIX date, in the time of this computer. */
export function formatDate(seconds) {
	return new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

/** A UNIX date as an <input type="datetime-local"> wants it, and back. */
export function toDateInput(seconds) {
	const date = new Date(seconds * 1000);
	return new Date(date - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
export function fromDateInput(text) { return Math.floor(new Date(text).getTime() / 1000); }
