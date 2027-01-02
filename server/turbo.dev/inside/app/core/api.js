// Every action of the server, by its name (API_SPECIFICATION.md). A host is what hostOf gives: each action takes the one
// that it is for, and never the one that is on the screen. They return { message, waiting } or throw an ApiError.

import { encode } from './encoding.js';
import { query, send, upload } from './http.js';
import { readHost, readServer, readSubdomains } from './model.js';

const DELETION_TIME = 300000; // A site may have many files

const of = (host, parameters) => ({ s: host.domain, d: host.sub, ...parameters });
const flag = (on) => (on ? '1' : '0');

/** Leaves out what isn't known: an empty parameter also says something. */
const given = (parameters) => Object.fromEntries(Object.entries(parameters).filter(([, value]) => value != null));

// What is read
export const getServer = async () => readServer(await query('sites'));
export const getSubdomains = async (domain) => readSubdomains(await query('subdomains', { s: domain }));
export const getHost = async (host) => readHost(await query('subdomainData', of(host)));

// The session
export const signOut = () => send('', {}, { base: '/admin:signout:' });
export const closeSessions = (password) => send('closeSessions', { b: password });

// The server
export const setValue = (key, value, password) => send('set' + key, { a: value, b: password });
export const saveConfiguration = (password, overwrite) => setValue('C', overwrite ? 'overwrite' : '1', password);
export const deny = (address, until, password) => send('addDenied', { s: address, d: until, b: password });
export const allow = (address) => send('delDenied', { s: address });
export const setResponse = (code, template, password) => send('addHttpCodeResponse', { s: code, d: template, b: password });
export const deleteResponse = (code, password) => send('delHttpCodeResponse', { s: code, b: password });
export const setReplacement = (characters, token, password) => send('addCharsReplace', { s: characters, d: token, b: password });
export const deleteReplacement = (characters, password) => send('delCharsReplace', { s: characters, b: password });

// Sites
export const addSite = (domain) => send('addSite', { s: domain });
export const addSubdomain = (domain, sub) => send('addSubdomain', { s: domain, d: sub });
export const deleteHost = (host, password) => send('delSite', of(host, { b: password }), { timeout: DELETION_TIME });
export const uploadFiles = (host, body, options) => upload('hardUpload', of(host), body, options);

// The entries of a host. The names and the values travel with their character replacements (encode), but those of a
// preprocessor, which the server reads as they are.
export const addAlias = async (host, alias) => send('addAlias', of(host, { a: encode(alias) }));
export const deleteAlias = async (host, alias) => send('delAlias', of(host, { a: encode(alias) }));
export const addIndex = async (host, file) => send('addIndex', of(host, { a: encode(file) }));
export const deleteIndex = async (host, file) => send('delIndex', of(host, { a: encode(file) }));
export const setRewrite = async (host, source, target, password) => send('addRewrite', of(host, given({ a: encode(source), b: encode(target), c: password })));
export const deleteRewrite = async (host, source, password) => send('delRewrite', of(host, given({ a: encode(source), b: password })));
export const setHeader = async (host, name, value, password) => send('addHeader', of(host, { a: encode(name), b: encode(value), c: password }));
export const deleteHeader = async (host, name, password) => send('delHeader', of(host, { a: encode(name), b: password }));
export const setMIME = async (host, extension, type, password) => send('addMIME', of(host, { a: encode(extension), b: encode(type), c: password }));
export const deleteMIME = async (host, extension, password) => send('delMIME', of(host, { a: encode(extension), b: password }));
export const setPreprocessor = (host, extension, program, password) => send('addPreprocessor', of(host, { a: extension, b: program, c: password }));
export const deletePreprocessor = (host, extension, password) => send('delPreprocessor', of(host, { a: extension, b: password }));

// The settings of a host. cfg<KEY> takes its values as they are
export const setHTTPS = (host, on, password) => send('cfgS', of(host, given({ a: flag(on), b: password })));
export const setWwwToRoot = (host, on) => send('cfgR', of(host, { a: flag(on) }));
export const setRootToWww = (host, on) => send('cfgW', of(host, { a: flag(on) }));
export const setPrecompressed = (host, on) => send('cfgZ', of(host, { a: flag(on) }));
export const setUser = (host, name, password) => send('cfgU', of(host, { a: name, b: password }));
export const setUserPassword = (host, userPassword, password) => send('cfgK', of(host, { a: userPassword, b: password }));
export const setWritable = (host, folders, password) => send('cfgD', of(host, { a: folders, b: password }));

// Certificates with Certbot, of a host and of the panel
export const setEmail = (host, email, password) => send('cfgE', of(host, given({ a: email, b: password })));
export const setAdapter = (host, adapter, password) => send('cfgA', of(host, given({ a: adapter, b: password })));
export const issueCertificate = (host, details = {}) => send('cfgC', of(host, given({ a: '1', z: details.email, y: details.adapter, b: details.password })));
export const deleteCertificate = (host, stopUsing, password) => send('cfgC', of(host, { a: '0', x: flag(stopUsing), b: password }));
export const issuePanelCertificate = (details = {}) => send('cfgPC', given({ a: '1', z: details.email, y: details.adapter, b: details.password }));
export const deletePanelCertificate = (password) => send('cfgPC', { a: '0', b: password });

// Automatic certificates. Without a host, the panel's own
export const setAutomatic = ({ mode, email, accepted, password }) => send('cfgAC', given({ a: mode, z: email, t: accepted ? '1' : null, b: password }));
export const setCertificateMode = (host, mode, password) => (host ? send('cfgM', of(host, given({ a: mode, b: password }))) : send('cfgPM', given({ a: mode, b: password })));
export const askCertificate = (host, tryNow) => (host ? send('cfgN', of(host, { a: flag(tryNow) })) : send('cfgPN', { a: flag(tryNow) }));
