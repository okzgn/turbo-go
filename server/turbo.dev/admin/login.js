// The page to sign in. It is public, so it shares nothing with the panel but its stylesheets.

const TIMEOUT = 30000;

const form = document.querySelector('form');
const user = form.elements.u;
const password = form.elements.p;
const button = form.querySelector('button');
const problem = form.querySelector('[role="alert"]');

function say(text) {
	problem.textContent = text;
	problem.hidden = !text;
}

/** Why the server refused the login. */
async function reasonOf(response) {
	const seconds = Math.max(1, Number(response.headers.get('Retry-After')) || 1);
	const wait = seconds + (seconds === 1 ? ' second' : ' seconds');
	switch (response.status) {
		case 400: return 'Bad request: try again';
		case 403: // The default password from another machine has a reason of its own
			if (response.headers.get('X-Turbo-Login') === 'local-only') { return response.text(); }
			return 'Wrong user or password';
		case 413: return 'User or password too long';
		case 429: return 'Too many failed attempts: wait ' + wait;
		case 503: return 'Server busy: try again in ' + wait;
	}
	return 'Error ' + response.status + ': try again';
}

async function signIn() {
	const response = await fetch('/admin:', {
		method: 'POST',
		body: new URLSearchParams({ u: user.value, p: password.value }),
		signal: AbortSignal.timeout(TIMEOUT),
	});
	if (!response.ok) { return reasonOf(response); }
	return (await response.text()).startsWith('ok') ? '' : 'Try again';
}

form.addEventListener('submit', async (event) => {
	event.preventDefault();
	const empty = [user, password].find((input) => !input.value);
	if (empty) { return empty.focus(); }

	say('');
	button.disabled = true;
	button.setAttribute('aria-busy', 'true');
	let reason;
	try {
		reason = await signIn();
	} catch (error) {
		reason = error.name === 'TimeoutError' ? 'No response in 30 seconds: try again' : 'Network error: check the connection and try again';
	}
	if (!reason) { return location.assign('/admin:inside:'); }

	button.disabled = false;
	button.removeAttribute('aria-busy');
	say(reason);
	password.select();
	password.focus();
});
