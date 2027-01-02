// The panel starts here.
//
//   core/   what it knows: the server (http, api, model), the state (store), the addresses (router) and the formats
//   ui/     what it is drawn with: components, forms and messages. Nothing of Turbo
//   views/  the pages: each one is a function that draws what the store has
//
// Turbo joins these files in the page when it serves it (assemblePage, in a.turbo.z.admin.page.go). For that, they only
// use "import { a, b } from './x.js';" and "export" before const, function, async function or class.

import { startShell } from './views/shell.js';

startShell(document.getElementById('app'));
