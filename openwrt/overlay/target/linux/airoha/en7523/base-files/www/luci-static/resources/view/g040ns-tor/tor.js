'use strict';
'require view';
'require form';
'require rpc';
'require fs';
'require uci';
'require network';
'require tools.widgets as widgets';

const callServices = rpc.declare({
	object: 'service',
	method: 'list',
	expect: { '': {} }
});

const callNetdevs = rpc.declare({
	object: 'network.device',
	method: 'status',
	expect: { '': {} }
});

// DeviceSelect with the default device list hides raw WiFi netdevs such as
// phy0-ap0.  Feed it every netdev from ubus so AP/STA netdevs can be picked.
const G040DeviceSelect = widgets.DeviceSelect.extend({
	__name__: 'form.G040NSDeviceSelect',

	load: function(section_id) {
		return Promise.all([
			L.resolveDefault(callNetdevs(), {}),
			network.getNetworks()
		]).then(L.bind(function(data) {
			const devs = data[0] || {};
			this.devices = [];
			for (const name of Object.keys(devs).sort())
				this.devices.push(network.instantiateDevice(name));
			this.networks = data[1] || null;
			return form.ListValue.prototype.load.call(this, section_id);
		}, this));
	}
});

return view.extend({
	load: function() {
		return Promise.all([
			L.resolveDefault(callServices(), {}),
			L.resolveDefault(fs.read('/etc/g040ns-dns-servers'), ''),
			uci.load('tor'),
			uci.load('firewall'),
			L.resolveDefault(callNetdevs(), {})
		]);
	},

	render: function(data) {
		const services = data[0] || {};
		const dnsServers = data[1] || '';
		const devices = data[4] || {};
		const routingEnabled = uci.get('tor', 'conf', 'enabled') !== '0';
		const failClosed = uci.get('tor', 'conf', 'fail_closed') === '1';

		function isRunning(name) {
			const svc = services[name];
			if (!svc || !svc.instances)
				return false;
			return Object.keys(svc.instances).some(function(inst) {
				return svc.instances[inst].running;
			});
		}

		let dnsMode;
		if (dnsServers.indexOf('127.0.0.1#5353') !== -1)
			dnsMode = _('Tor DNSPort (127.0.0.1#5353)');
		else if (dnsServers.indexOf('1.1.1.1') !== -1)
			dnsMode = _('WAN DNS fallback (1.1.1.1 / 8.8.8.8)');
		else
			dnsMode = _('Unknown');

		const torRunning = isRunning('tor');
		const guardRunning = isRunning('g040ns-tor-guard');

		function listText(v) {
			if (!v)
				return '';
			return (Array.isArray(v) ? v : [v]).join(', ');
		}

		const sourcesText = [listText(uci.get('tor', 'conf', 'source_networks') ||
			uci.get('tor', 'conf', 'source_zones')),
			listText(uci.get('tor', 'conf', 'source_ifaces'))]
			.filter(function(x) { return x.length > 0; }).join(' + ') ||
			_('LAN interface (default)');

		let m, s, o;

		m = new form.Map('tor', _('GW040-NS LAN Tor'),
			_('Whole-LAN transparent Tor for TCP and DNS. LAN-to-LAN traffic and router management stay local; non-DNS UDP goes direct.'));

		s = m.section(form.NamedSection, 'conf', 'tor', _('Status'));

		o = s.option(form.DummyValue, '_routing', _('Tor routing'));
		o.rawhtml = true;
		o.default = routingEnabled ? _('Enabled') : _('Disabled');

		o = s.option(form.DummyValue, '_tor_status', _('Tor process'));
		o.rawhtml = true;
		o.default = torRunning ? _('Running') : _('Stopped');

		o = s.option(form.DummyValue, '_guard_status', _('Tor guard'));
		o.rawhtml = true;
		o.default = guardRunning ? _('Running') : _('Stopped');

		o = s.option(form.DummyValue, '_sources', _('Tor traffic from'));
		o.rawhtml = true;
		o.default = sourcesText;

		o = s.option(form.DummyValue, '_dns_mode', _('DNS upstream'));
		o.rawhtml = true;
		o.default = dnsMode;

		o = s.option(form.DummyValue, '_policy_mode', _('Failure policy'));
		o.rawhtml = true;
		o.default = failClosed ? _('Fail closed') : _('Fail open');

		o = s.option(form.Flag, 'enabled', _('Enable Tor routing'),
			_('When enabled, LAN TCP and DNS go through Tor. When disabled, LAN traffic uses the direct WAN like a stock router (the Tor daemon keeps running so re-enabling is instant).'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'fail_closed', _('Fail closed'),
			_('When enabled, LAN internet and direct DNS are blocked while Tor has no usable circuit. When disabled (default), traffic falls back to the direct WAN. The guard applies the change within a few seconds.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(widgets.NetworkSelect, 'source_networks', _('Source interfaces'),
			_('Logical interfaces whose traffic flows into Tor (the Interfaces tab under Network).'));
		o.multiple = true;
		o.rmempty = true;

		o = s.option(G040DeviceSelect, 'source_ifaces', _('Source devices'),
			_('Network devices whose ingress traffic flows into Tor (the Devices tab under Network), e.g. phy0-ap0, phy1-ap0, lan1-4.'));
		o.multiple = true;
		o.noaliases = true;
		o.rmempty = true;

		return m.render();
	}
});
