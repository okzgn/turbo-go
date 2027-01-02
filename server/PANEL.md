# The Panel

The pages of `/admin:` are in [`turbo.dev`](./turbo.dev), which goes inside the binary. They are HTML, CSS and JavaScript as the browser reads them: there is nothing to install, and no step between writing and seeing it.

## Working on It

1. Copy `server/turbo.dev` to the sites directory of a Turbo of yours.
2. Sign in, change a file there and reload the page. The browser loads each module by itself, with its name and its lines.
3. Take your changes back to `server/turbo.dev` and run the tests ([TESTING.md](../TESTING.md)).

Nothing of this needs Turbo to be compiled again.

## What There Is

| Folder | What it has |
|---|---|
| `admin/css/` | The design system, which both pages share: `tokens.css` (colors, sizes), `base.css` (the elements of HTML) and `components.css` (buttons, fields, cards, rows) |
| `admin/` | The sign-in page, the fonts and the image |
| `inside/app/core/` | What the panel knows, without drawing anything: `api.js` has every action of the server by its name, `store.js` what has been read, `router.js` the addresses and `values.js` the formats |
| `inside/app/ui/` | What it is drawn with: components, forms (`openForm`) and messages. Nothing there is of Turbo |
| `inside/app/views/` | The pages, and the tabs of a site (`site-*.js`) |
| `inside/css/` | `layout.css`, the menu and the frame, and `views.css`, what only some pages have |

`views` uses `ui` and `core`; `ui` uses `core`; `core` uses nothing else.

## How It Works

- **A view is a function** that returns the elements of its page from what the store has. When the store changes, the page is drawn again, and the focus stays where it was.
- **Nothing is guessed.** After an action, the panel asks the server again for what it has changed.
- **An action takes its host** as its first argument. It never looks at which one is open.
- **A form asks everything at once,** the current password too, and stays open with the reason if the server refuses it.
- **Texts are never HTML:** `h()` creates elements, and what it gets as a child is text.

## To Add Something

- **A limit or a time:** a line in `GROUPS`, in `views/limits.js`.
- **An action:** a line in `core/api.js`.
- **A page:** its file in `views/`, and a line in `PAGES`, in `views/shell.js`, with an icon of the same name in `ui/icons.js`.
- **A tab of a site:** its file, and a line in `TABS`, in `views/site.js`.
- **A color or a size:** in `tokens.css`, with its value for the light theme and for the dark one (`light-dark()`). The other stylesheets only use its name.

## How It Is Served

Turbo joins each page with its stylesheets and its modules when it serves it ([`a.turbo.z.admin.page.go`](./a.turbo.z.admin.page.go)). A visit is then a single request, which matters with a low limit of requests, and the `Content-Security-Policy` allows only that script and that style, by their hashes.

So that they can be joined, the modules keep to this, and a test checks it:

- An import is a line: `import { a, b } from './x.js';` or `import * as api from './api.js';`.
- `export` goes before `const`, `function`, `async function` or `class`.
- Two modules don't import each other.

If a copy of `turbo.dev` in the sites directory has the page itself (`#.html`), the page is sent as it is, and the browser loads each file. Without it, the files that are there take the place of the embedded ones in the joined page.
