/** What an action of the server couldn't do, in words to show. status is that of HTTP, or 0 without an answer. */
export class ApiError extends Error {
	constructor(message, status) {
		super(message);
		this.status = status;
	}
}
