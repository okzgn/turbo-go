// What the server sends, with names that say what it is. The one-letter keys of the API are only here and in api.js.

/** The settings come escaped, with a "+" for each space. */
function unescaped(value) {
	const text = String(value ?? '').replace(/\+/g, ' ');
	try { return decodeURIComponent(text); }
	catch { return text; }
}

const isOn = (value) => value != null && value !== '0' && value !== false;

/** A site or one of its subdomains: sub is '' for the site itself. */
export function hostOf(domain, sub = '') {
	return { domain, sub, name: sub ? sub + '.' + domain : domain };
}

/** The settings of a host ("!"), or null for a domain kept without its folder "@", which has none. */
export function readSettings(raw) {
	if (!raw) { return null; }
	const certificate = unescaped(raw.C);
	return {
		https: isOn(raw.S),
		wwwToRoot: isOn(raw.R),
		rootToWww: isOn(raw.W),
		precompressed: isOn(raw.Z),
		hasCertificate: certificate === '1',
		certificateProblem: certificate === '0' || certificate === '1' ? '' : certificate, // Of Certbot's last attempt
		email: unescaped(raw.E),
		adapter: unescaped(raw.A),
		writable: unescaped(raw.D),
		user: unescaped(raw.U),
		userOf: unescaped(raw.UI),
		userHasPassword: isOn(raw.UK),
		automatic: {
			on: raw.MM === 'auto',
			state: raw.MS || '', // active, working, waiting, failed or ending
			date: raw.MU || '',
			covers: raw.MH === '1',
		},
	};
}

/** Whether a host is reached by HTTPS: with its certificate, in the automatic mode; redirected to it, in the manual one. */
export function hasHTTPS(settings) {
	return !!settings && (settings.automatic.on ? settings.automatic.covers : settings.https);
}

/** An entry that can't be deleted comes as { f: value }. */
function fixable(raw) {
	return Object.entries(raw || {}).map(([key, value]) => (value && typeof value === 'object' ? { key, value: value.f, fixed: true } : { key, value, fixed: false }));
}

const SECTIONS = new Set(['.', '_', '@', '#', '~']);
const byName = (a, b) => a.localeCompare(b, 'en', { numeric: true });

/** The state of the server (sites). */
export function readServer(raw) {
	const general = raw['.'] || {};
	return {
		sites: Object.keys(raw).filter((key) => !SECTIONS.has(key)).sort(byName).map((domain) => ({ domain, settings: readSettings(raw[domain]['!']) })),
		dormant: Object.entries(raw['~'] || {}).flatMap(([domain, subs]) => (subs || []).map((sub) => hostOf(domain, sub))),
		replacements: fixable(raw._),
		denied: Object.entries(raw['@'] || {}).map(([address, until]) => ({ address, until: Number(until) })),
		responses: fixable(raw['#']).sort((a, b) => a.key - b.key),
		values: general, // The ones of set<KEY>, by their key
		panel: {
			hosts: general.PA || '',
			sitesHaveUsers: general.ISO === '1',
			isolationNotice: general.ISO === '1' ? '' : general.ISO || '',
			defaultPassword: general.DEF === '1',
			certificate: { active: general.PCC === true, working: general.PCC === 'WAIT', email: general.PCE || '', adapter: general.PCA || '' },
			automatic: { on: general.PMM === 'auto', state: general.PMS || '', date: general.PMU || '' },
		},
		automatic: {
			accepted: general.CAA === '1', // The terms of the authority: without them, every site is in the manual mode
			byDefault: general.CM !== 'manual',
			chosen: general.CM === 'manual', // Said that the certificates are made by hand
			possible: general.CAH === '1',
			email: general.CE || '',
			terms: general.CAU || '',
		},
	};
}

/** The lists of a host, which come together in subdomainData. */
export function readHost(raw) {
	return {
		settings: readSettings(raw['!']),
		aliases: Object.keys(raw['&'] || {}),
		rewrites: raw['='] || {},
		headers: raw['.'] || {},
		mimes: raw.$ || {},
		preprocessors: raw['?'] || {},
		indexes: Object.entries(raw['-'] || {}).sort((a, b) => a[1] - b[1]).map(([name]) => name),
	};
}

/** The subdomains of a site (subdomains): [{ sub, settings }], with '' for the site itself if it has its "@". */
export function readSubdomains(raw) {
	return Object.keys(raw).sort(byName).map((sub) => ({ sub, settings: readSettings(raw[sub]['!']) }));
}
