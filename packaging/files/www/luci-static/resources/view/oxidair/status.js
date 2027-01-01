// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require dom';
'require form';
'require fs';
'require poll';
'require uci';
'require view';

/*
 * The state of Oxidair, from "oxidair -status". Names of networks and devices
 * come from UniFi and the air. They only ever become text nodes: E(tag, attr,
 * [ text ]) with the text in an array, never a string that could be HTML.
 */

const PROG = '/usr/bin/oxidair';
const INIT = '/etc/init.d/oxidair';

const CSS = `
.ox-row { display: flex; flex-wrap: wrap; gap: .25em .75em; padding: .6em 0; border-top: 1px solid rgba(128,128,128,.3) }
.ox-row:first-child { border-top: 0 }
.ox-row > .ox-name { flex: 0 0 13em; font-weight: bold; overflow-wrap: anywhere }
.ox-row > .ox-text { flex: 1 1 16em; min-width: 0; overflow-wrap: anywhere }
.ox-text > div + div { margin-top: .3em }
.ox-badge { display: inline-block; padding: .1em .6em; border-radius: 1em; color: #fff; background: #5f6368; font-size: 90%; white-space: nowrap }
.ox-good { background: #2e7d32 } .ox-warn { background: #8a5a00 } .ox-bad { background: #b3261e }
.ox-dim { opacity: .75 }
.ox-grid { display: grid; grid-template-columns: auto 1fr 1fr; gap: .4em 1em; overflow-wrap: anywhere }
.ox-grid + ul { margin-top: .75em }
.ox-grid > b { overflow-wrap: normal }
.ox-more summary { cursor: pointer; padding: .5em 0 }
.ox-log { max-height: 24em; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 85% }
@media (max-width: 600px) { .ox-row > .ox-name { flex-basis: 100% } .ox-row > .ox-text { flex-basis: 100% } }
`;

const CHECKS = {
	'model': _('Model for UniFi'), 'service': _('Oxidair is switched on'), 'apply': _('Only look'),
	'daemon': _('Oxidair runs'), 'daemon options': _('Settings in use'), 'state': _('Saved state'),
	'adoption': _('Adopted'), 'settings': _('Settings from UniFi'), 'rollback': _('Going back to old settings'),
	'inform_url': _('Address of UniFi'), 'inform address': _('Address in use'), 'controller': _('Connection to UniFi'),
	'discovery': _('Search by UniFi'), 'access point': _('Reading the router'), 'boot': _('Start with the router'),
	'br-lan': _('Home network'), 'gateway': _('Way to the internet'), 'mesh': _('Connection without a cable'),
	'ports': _('Ethernet sockets'), 'swconfig': _('Ethernet switch'), 'radios': _('Wi-Fi radios'),
	'radios off': _('Radios switched off'), 'hostapd': _('Wi-Fi package'), 'iw': _('Wi-Fi tool'),
	'hostapd-utils': _('Blocking devices'), 'nftables': _('Firewall program'),
	'kmod-nft-bridge': _('Guest and network protection'), 'kmod-veth': _('Fast roaming to UniFi')
};

const ON_AIR = {
	'on': [ 'good', _('On the air') ],
	'off': [ '', _('Switched off in UniFi') ],
	'left_out': [ 'bad', _('Left out') ],
	'schedule': [ '', _('Off now, by its schedule') ],
	'look_only': [ '', _('Not used, “Only look” is on') ],
	'back': [ 'warn', _('Off, the settings were taken back') ],
	'waiting': [ 'warn', _('Not on the air yet') ]
};

const STATES = {
	'works': [ 'good', _('Works') ],
	'limited': [ 'warn', _('Limited') ],
	'off': [ '', _('Switched off') ],
	'no': [ 'bad', _('Not available') ],
	'never': [ '', _('Never') ]
};

const text = (...parts) => E('div', {}, [ parts.filter(p => p).join(' ') ]);
const dim = (...parts) => E('div', { 'class': 'ox-dim' }, [ parts.filter(p => p).join(' ') ]);
// A name from outside. Its own direction of writing must not turn the rest around
const foreign = (name) => E('bdi', {}, [ String(name) ]);
const badge = (kind, label) => E('span', { 'class': 'ox-badge' + (kind ? ' ox-' + kind : '') }, [ label ]);
const row = (name, ...content) => E('div', { 'class': 'ox-row' }, [
	E('div', { 'class': 'ox-name' }, [ name ]), E('div', { 'class': 'ox-text' }, content)
]);
const fold = (title, content, attr) => E('details', Object.assign({ 'class': 'ox-more' }, attr), [
	E('summary', {}, [ title ]), E('div', {}, content)
]);
const section = (title, content) => E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ title ]), content ]);

function ago(seconds) {
	if (seconds < 90)
		return _('%d seconds ago').format(seconds);
	if (seconds < 5400)
		return _('%d minutes ago').format(Math.round(seconds / 60));
	return _('%d hours ago').format(Math.round(seconds / 3600));
}

function status(...args) {
	return fs.exec(PROG, [ '-status', ...args ]).then(res => {
		if (res.code !== 0)
			throw new Error(res.stderr || _('The program ended with an error.'));
		return JSON.parse(res.stdout);
	});
}

function renderTop(s) {
	const rows = [];
	const c = s.controller;
	if (s.running)
		rows.push(row(_('Oxidair'), badge('good', _('Runs')), dim(_('Version'), s.version)));
	else if (s.enabled)
		rows.push(row(_('Oxidair'), badge('bad', _('Does not run')),
			text(_('It is switched on and does not run. The check below says why.'))));
	else
		rows.push(row(_('Oxidair'), badge('', _('Switched off')),
			text(_('UniFi does not see this router. Switch Oxidair on in the settings below.'))));

	if (s.running) {
		const where = E('div', { 'class': 'ox-dim' }, [ foreign(c.url) ]);
		if (c.connected)
			rows.push(row(_('Connection to UniFi'), badge('good', _('Connected')),
				text(_('UniFi answered %s.').format(ago(c.contact))), where));
		else if (s.settings.state == 'progress')
			rows.push(row(_('Connection to UniFi'), badge('warn', _('Busy')),
				text(_('New settings are being tried out. Until that is done the router does not report to UniFi.')), where));
		else if (c.contact != null && c.contact < 180)
			rows.push(row(_('Connection to UniFi'), badge('warn', _('Waiting')),
				text(_('UniFi answered last %s. Shortly after new settings that is normal.').format(ago(c.contact))), where));
		else
			rows.push(row(_('Connection to UniFi'), badge('bad', _('No answer')),
				text(c.contact == null
					? _('UniFi has not answered since Oxidair started. Is the address right, and is UniFi running?')
					: _('UniFi answered last %s. The Wi-Fi goes on with the last settings.').format(ago(c.contact))), where));
	}

	rows.push(row(_('Adopted by UniFi'), ...({
		'yes': [ badge('good', _('Yes')) ],
		'waiting': [ badge('warn', _('Almost')), text(_('UniFi has adopted the router and has not confirmed it yet.')) ],
		'no': [ badge('', _('No')), text(!s.running
			? _('First switch Oxidair on. Then the router is listed in UniFi under Devices.')
			: c.connected ? _('Open UniFi, go to Devices, and click Adopt at this router.')
			: _('First the connection to UniFi has to work. Then the router is listed in UniFi under Devices.')) ],
		'unreadable': [ badge('bad', _('Not known')), text(_('The saved state cannot be read. See the check below.')) ]
	}[s.adoption] || [])));

	const at = s.settings.at ? new Date(s.settings.at * 1000).toLocaleString() : '';
	const state = {
		'confirmed': [ badge('good', _('In use')), text(_('The router uses the settings of UniFi.')) ],
		'progress': [ badge('warn', _('Being tried out')),
			text(_('The router goes back by itself if something does not work with them. That takes up to six minutes.')) ],
		'back': [ badge('bad', _('Taken back')),
			text(_('The last settings did not work, so the router went back to the ones before.'), s.settings.why),
			text(s.settings.again ? _('It tries them again by itself.') : _('Change something in UniFi, then it tries again.')),
			at ? dim(at) : '' ]
	}[s.settings.state];
	if (s.look_only)
		rows.push(row(_('Settings from UniFi'), badge('warn', _('Only look')),
			text(_('UniFi\'s settings are received and not used. Nothing on this router is changed.'))));
	else if (state && !s.running)
		rows.push(row(_('Settings from UniFi'), badge('', _('Not followed')),
			text(_('The Wi-Fi stays as it is. Changes in UniFi do not arrive until Oxidair runs.'))));
	else if (state)
		rows.push(row(_('Settings from UniFi'), ...state.filter(n => n)));
	else
		rows.push(row(_('Settings from UniFi'), badge('', _('None yet')), text(_('UniFi sends them after the adoption.'))));
	return E('div', {}, rows);
}

function renderModel(s) {
	const r = s.look, m = s.model;
	const bands = (list) => list.map(b => b.band).join(' + ') || _('none');
	const streams = (list) => list.map(b => b.band + ': ' + b.streams).join(', ') || '–';
	const line = (name, seen, real) => [ E('b', {}, [ name ]), E('span', {}, [ seen ]), E('span', {}, [ real ]) ];
	return E('div', {}, [
		E('div', { 'class': 'ox-grid' }, [].concat(
			line('', E('b', {}, [ _('UniFi sees') ]), E('b', {}, [ _('It really is') ])),
			line(_('Device'), m ? '%s (%s)'.format(m.name, m.code) : _('a model that Oxidair does not know'), foreign(r.name || '–')),
			line(_('Wi-Fi'), m ? 'Wi-Fi ' + m.gen : '–', r.gen ? (r.gen == 6 ? _('Wi-Fi 6 or newer') : 'Wi-Fi ' + r.gen) : '–'),
			line(_('Radios'), m ? bands(m.bands) : '–', bands(r.radios)),
			line(_('Streams'), m ? streams(m.bands) : '–', streams(r.radios)),
			line(_('System'), 'UniFi', foreign(r.release || 'OpenWrt'))
		)),
		E('ul', {}, r.follows.map(f => E('li', {}, [ f ])))
	]);
}

function renderNetworks(s) {
	const r = s.look;
	if (!r.wlans.length)
		return text(s.adoption == 'no' ? _('They come after UniFi has adopted the router.')
			: r.no_wlans || _('UniFi has no Wi-Fi network for this access point.'));
	const rows = r.wlans.map(w => {
		const states = {};
		w.radios.forEach(o => (states[o.state] = states[o.state] || []).push(o.band));
		const kinds = [ w.guest ? (w.portal ? _('guests, with a login page') : _('guests')) : '',
			w.vlan ? _('separate network, VLAN %s').format(w.vlan) : _('home network') ];
		return row(foreign(w.ssid || _('(no name)')),
			...Object.keys(states).map(k => E('div', {}, [
				badge(...(ON_AIR[k] || [ '', k ])), ' ', states[k].filter(b => b).join(' + ')
			])),
			dim(kinds.filter(k => k).join(', ')),
			...w.left_out.map(l => E('div', {}, [
				E('b', {}, [ l.what + ': ' ]), l.why, ' ', l.fix, ' ',
				E('span', { 'class': 'ox-dim' }, [ '(', foreign(l.detail), ')' ])
			])));
	});
	if (s.look_only && r.changes)
		rows.unshift(text(_('Changes to this router if you switch “Only look” off: %d').format(r.changes)));
	if (r.notes.length)
		rows.push(fold(_('Technical notes'), [ E('ul', {}, r.notes.map(n => E('li', {}, [ foreign(n) ]))) ]));
	return E('div', {}, rows);
}

function renderFeatures(s) {
	return E('div', {}, s.look.features.map(f =>
		row(f.name, badge(...STATES[f.state]), text(f.why), f.fix ? dim(f.fix) : '')));
}

function renderChecks(s) {
	const show = (c) => row(CHECKS[c.check] || c.check,
		badge(...({ 'OK': [ 'good', _('Fine') ], 'INFO': [ '', _('Note') ], 'WARN': [ 'warn', _('Hint') ], 'FAIL': [ 'bad', _('Problem') ] }[c.result])),
		E('div', {}, [ foreign(c.found) ]),
		c.fix ? E('div', {}, [ E('b', {}, [ _('What helps: ') ]), foreign(c.fix) ]) : '',
		dim(c.check));
	const open = s.look.checks.filter(c => c.result == 'FAIL').concat(s.look.checks.filter(c => c.result == 'WARN'));
	const fine = s.look.checks.filter(c => !open.includes(c));
	return E('div', {}, [
		open.length ? E('div', {}, open.map(show)) : text(_('No problem was found.')),
		fine.length ? fold(_('%d checks without a problem').format(fine.length), fine.map(show)) : ''
	]);
}

return view.extend({
	load: function() {
		// A slow router takes some seconds for a check, rpcd allows it 30
		L.env.rpctimeout = Math.max(L.env.rpctimeout || 0, 40);
		return Promise.all([
			status('-quick').catch(e => ({ error: e })),
			L.resolveDefault(uci.load('oxidair'))
		]);
	},

	// Nothing of this page works without the program, so the error is shown as it is
	failed: function(where, e) {
		dom.content(where, E('div', { 'class': 'alert-message warning' }, [
			E('p', {}, [ _('Oxidair could not be asked. If you have just installed or updated it, log out of this page and in again.') ]),
			E('p', { 'class': 'ox-dim' }, [ String(e.message || e) ])
		]));
	},

	refresh: function() {
		if (this.checking)
			return Promise.resolve();
		return status('-quick').then(s => dom.content(this.top, renderTop(s)), e => this.failed(this.top, e));
	},

	// One at a time. Somebody else can have this page open, too: then it waits
	check: function() {
		if (this.checking)
			return this.checking;
		const button = this.button;
		button.disabled = true;
		button.classList.add('spinning');
		const ask = (left) => status().then(s => {
			if (!s.busy)
				return s;
			if (!left)
				throw new Error(_('Another check is still running.'));
			return new Promise(done => window.setTimeout(done, 3000)).then(() => ask(left - 1));
		});
		this.checking = ask(15).then(s => this.show(s), e => {
			for (const part of Object.values(this.parts))
				this.failed(part, e);
		}).finally(() => {
			this.checking = null;
			button.disabled = false;
			button.classList.remove('spinning');
		});
		return this.checking;
	},

	show: function(s) {
		dom.content(this.top, renderTop(s));
		if (s.look.problem) {
			for (const part of [ 'model', 'networks', 'features' ])
				dom.content(this.parts[part], text(s.look.problem));
		}
		else {
			dom.content(this.parts.model, renderModel(s));
			dom.content(this.parts.networks, renderNetworks(s));
			dom.content(this.parts.features, renderFeatures(s));
			this.suggest(s.look.suggested);
		}
		dom.content(this.parts.checks, renderChecks(s));
	},

	// The models like this router move to the top of the list
	suggest: function(codes) {
		const select = this.settings.querySelector('[data-name="model"] select');
		if (!select || !codes.length || select.querySelector('optgroup'))
			return;
		const chosen = select.value;
		const all = Array.from(select.options);
		const group = (label, options) => {
			const g = E('optgroup', { 'label': label });
			options.filter(o => o).forEach(o => g.appendChild(o));
			select.appendChild(g);
		};
		const near = codes.map(c => all.find(o => o.value == c));
		group(_('Like this router'), near);
		group(_('All others'), all.filter(o => !near.includes(o)));
		select.value = chosen;
	},

	log: function(where) {
		return fs.exec('/sbin/logread', [ '-e', 'oxidair' ]).then(res => {
			const lines = (res.stdout || '').trim().split('\n').slice(-40).join('\n');
			dom.content(where, E('pre', { 'class': 'ox-log' }, [ lines || _('The log has nothing about Oxidair.') ]));
		}, e => this.failed(where, e));
	},

	form: function(models) {
		const m = new form.Map('oxidair');
		m.readonly = !L.hasViewPermission();
		const s = m.section(form.NamedSection, 'main', 'unifi', _('Settings'));
		s.tab('main', _('Basics'));
		s.tab('more', _('More'));

		// All words that OpenWrt takes for yes and no
		const flag = (tab, name, title, help, on, preset) => {
			const o = s.taboption(tab, form.Flag, name, title, help);
			o.enabled = on ? '1' : '0';
			o.disabled = on ? '0' : '1';
			o.default = preset;
			o.rmempty = false;
			o.load = (id) => {
				const v = uci.get('oxidair', id, name);
				if ([ '1', 'on', 'true', 'yes', 'enabled' ].includes(v))
					return '1';
				return [ '0', 'off', 'false', 'no', 'disabled' ].includes(v) ? '0' : preset;
			};
			return o;
		};
		let o = flag('main', 'enabled', _('Switch Oxidair on'), _('The router shows up in UniFi as an access point. If you have guest networks, switch them off in UniFi before you switch this off.'), true, '0');

		o = s.taboption('main', form.Value, 'inform_url', _('Address of UniFi'),
			_('The address that you open UniFi with, for example 192.0.2.1. It counts until UniFi has adopted the router, after that UniFi tells the router where it is.'));
		o.rmempty = false;
		o.load = (id) => {
			const v = uci.get('oxidair', id, 'inform_url') || '';
			const plain = v.match(/^http:\/\/([^\/:@?#]+):8080\/inform$/);
			return plain ? plain[1] : v;
		};
		o.write = (id, v) => uci.set('oxidair', id, 'inform_url', /^https?:\/\//.test(v) ? v : 'http://%s:8080/inform'.format(v));
		o.validate = (id, v) => /^https?:\/\/[^\s\/]+(\/\S*)?$/.test(v) || /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(v)
			|| _('Please type an address such as 192.0.2.1');

		o = s.taboption('main', form.ListValue, 'model', _('Model for UniFi'),
			_('UniFi takes the router for this model and offers the settings of it. For another model remove the router in UniFi, save the new model here, and adopt the router again.'));
		o.default = 'U7PG2';
		o.rmempty = false;
		o.load = (id) => (uci.get('oxidair', id, 'model') || 'U7PG2').toUpperCase();
		const current = (uci.get('oxidair', 'main', 'model') || 'U7PG2').toUpperCase();
		if (!models.some(x => x.code == current))
			o.value(current, current);
		for (const x of models)
			o.value(x.code, '%s (%s), %s'.format(x.name, x.code, x.gen ? 'Wi-Fi ' + x.gen : x.bands.map(b => b.band).join(' + ')));

		flag('main', 'apply', _('Only look'),
			_('The router shows up in UniFi, and nothing on it is changed. Good for a first try.'), false, '1');

		flag('more', 'discovery', _('Let UniFi find the router'),
			_('For when you do not know the address of UniFi. The router announces itself for 15 minutes. In that time anyone in your network could adopt it.'), true, '0');
		flag('more', 'ft_relay', _('Fast roaming to UniFi access points'),
			_('Devices move between this router and UniFi access points without a break. Needs the package kmod-veth.'), true, '1');
		flag('more', 'mesh_uplink', _('Connect over Wi-Fi when the cable is out'),
			_('Careful: While it does, the Ethernet sockets of this router are off. A device that is plugged in has no network.'), true, '0');
		flag('more', 'mesh_downlink', _('Let other access points connect over this one'),
			_('Careful: The Wi-Fi restarts once when you switch it on. It is not tested with a real UniFi access point.'), true, '0');
		o = s.taboption('more', form.Value, 'uplink_port', _('Socket of the cable to your network'),
			_('Careful: With the wrong socket, separate networks (VLAN) have no connection. Leave it empty and the router finds out by itself.'));
		o.placeholder = _('found by itself');
		o.validate = (id, v) => /^[A-Za-z0-9._-]{0,15}$/.test(v) || _('Please type the name of a socket such as wan or lan1');
		return m.render();
	},

	render: function([ first ]) {
		const wait = () => E('div', {}, [ E('em', { 'class': 'spinning' }, [ _('The router is being checked. That can take a minute.') ]) ]);
		this.top = E('div', {}, []);
		this.parts = { model: wait(), networks: wait(), features: wait(), checks: wait() };
		this.button = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button', 'click': () => this.check() }, [ _('Check again') ]);
		if (first.error)
			this.failed(this.top, first.error);
		else
			dom.content(this.top, renderTop(first));

		const log = E('div', {}, []);
		const logs = fold(_('The last lines of the log'), [ log ], { 'toggle': (ev) => ev.target.open && this.log(log) });

		// The settings start the service again when it runs. This also brings it
		// up when it does not, and lets it start with the router
		document.addEventListener('uci-applied', () => {
			if (uci.get('oxidair', 'main', 'enabled') == '1')
				for (const what of [ 'start', 'enable' ])
					L.resolveDefault(fs.exec(INIT, [ what ]));
		});

		return this.form(first.models || []).then(settings => {
			this.settings = settings;
			poll.add(() => this.refresh(), 10);
			window.setTimeout(() => this.check(), 0);
			return E('div', {}, [
				E('style', {}, [ CSS ]),
				E('h2', {}, [ 'Oxidair' ]),
				E('p', {}, [ _('Oxidair shows this router in UniFi as an access point. Here you see what that does, and what does not work.') ]),
				section(_('Status'), this.top),
				section(_('What UniFi sees'), this.parts.model),
				section(_('Wi-Fi networks from UniFi'), this.parts.networks),
				section(_('What works on this router'), this.parts.features),
				section(_('Check'), E('div', {}, [ this.parts.checks, E('p', {}, [ this.button ]) ])),
				settings,
				section(_('Log'), logs)
			]);
		});
	}
});
