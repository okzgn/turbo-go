// The icons: lines on a grid of 24, which take the colour of the text.

const SVG = 'http://www.w3.org/2000/svg';

const PATHS = {
	sites: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3',
	limits: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4',
	denied: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M5.7 5.7l12.6 12.6',
	responses: 'M4 5h16v14H4zM4 9h16M9.5 12.5l5 4M14.5 12.5l-5 4',
	replacements: 'M4 8h14M15 5l3 3-3 3M20 16H6M9 13l-3 3 3 3',
	panel: 'M4 5h16v14H4zM10 5v14M13.5 9.5h3M13.5 13h3',
	certificates: 'M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 14.5v2',
	help: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.7M12 16.7v.1',
	signOut: 'M14 4h5v16h-5M4 12h11M11 8l4 4-4 4',
	menu: 'M4 7h16M4 12h16M4 17h16',
	close: 'M6 6l12 12M18 6L6 18',
	add: 'M12 5v14M5 12h14',
	edit: 'M5 19l1-4L16 5l3 3L9 18zM13.5 7.5l3 3',
	remove: 'M5 7h14M9.5 7V4.5h5V7M7 7l.8 12.5h8.4L17 7M10.5 10.5v5.5M13.5 10.5v5.5',
	next: 'M9.5 6l6 6-6 6',
	open: 'M9 5H5v14h14v-4M13 5h6v6M19 5l-8.5 8.5',
	upload: 'M12 16V5M7.5 9.5L12 5l4.5 4.5M5 16v3h14v-3',
	save: 'M5 5h11l3 3v11H5zM8.5 5v4.5h6V5M8 19v-5.5h8V19',
};

export function icon(name) {
	const svg = document.createElementNS(SVG, 'svg');
	const attributes = { viewBox: '0 0 24 24', width: 20, height: 20, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' };
	for (const [key, value] of Object.entries(attributes)) { svg.setAttribute(key, value); }
	const path = document.createElementNS(SVG, 'path');
	path.setAttribute('d', PATHS[name]);
	svg.append(path);
	return svg;
}
