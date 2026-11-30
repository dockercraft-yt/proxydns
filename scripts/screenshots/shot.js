// Screenshot helper: pre-fills the "new entry" form with example values.
(function () {
  if (!location.hash.startsWith('#/new')) return;
  const iv = setInterval(() => {
    const form = document.querySelector('#app form');
    if (!form) return;
    clearInterval(iv);
    const inputs = form.querySelectorAll('input[type=text], input[type=number]');
    const selects = form.querySelectorAll('select');
    const set = (el, v, ev) => { el.value = v; el.dispatchEvent(new Event(ev, { bubbles: true })); };
    set(inputs[0], 'git.home.example.org', 'input');
    set(inputs[1], '192.168.10.25', 'input');
    set(inputs[2], '3000', 'input');
    // selects: scheme, access list, certificate
    for (const s of selects) {
      if ([...s.options].some((o) => o.text === 'LAN only')) set(s, '1', 'change');
      if ([...s.options].some((o) => o.text.startsWith('*.home'))) set(s, '1', 'change');
    }
  }, 50);
})();

// Screenshot helper: language (?lang=de|en), independent of the browser locale.
(function () {
  const lang = new URLSearchParams(location.search).get('lang');
  if (lang) localStorage.setItem('proxydns.lang', lang);
})();

// Screenshot helper: setup wizard on first start (?step=dns|proxy|check).
// Emulates an unconfigured installation and fills the form with example values.
(function () {
  const step = new URLSearchParams(location.search).get('step');
  if (!step) return;
  const json = (v) => new Response(JSON.stringify(v), { status: 200 });
  const realFetch = window.fetch;
  window.fetch = async (url, opts) => {
    if (url === '/api/settings/check') {
      return json({ ok: true, checks: [
        { kind: 'dns', provider: 'pihole', ok: true, count: 8, fields: [] },
        { kind: 'proxy', provider: 'npm', ok: true, count: 8, fields: [] }] });
    }
    const res = await realFetch(url, opts);
    if (url === '/api/auth/me') return json({ ...(await res.json()), configured: false });
    if (url === '/api/settings') {
      return json({ ...(await res.json()), dnsProvider: '', proxyProvider: '', piholeUrl: '', npmUrl: '', npmEmail: '',
        npmTargetIp: '', allowedDomains: '', piholePasswordSet: false, npmPasswordSet: false });
    }
    return res;
  };
  const VALUES = {
    dns: ['https://pi.hole', 'example-password', null, 'home.example.org'],
    proxy: ['https://npm.home.example.org', 'proxydns@home.example.org', 'example-password', null, '192.168.10.5'],
  };
  const steps = ['dns', 'proxy', 'check'];
  let at = 0;
  const iv = setInterval(() => {
    const tab = document.querySelector('.wizard .tab:not(:disabled)');
    if (!tab) return;
    const name = steps[at];
    tab.click();
    document.querySelectorAll('.wizard-panel input, .wizard-panel textarea').forEach((el, i) => {
      if (!VALUES[name][i]) return;
      el.value = VALUES[name][i];
      el.dispatchEvent(new Event('input', { bubbles: true }));
    });
    if (name === step) { document.activeElement.blur(); clearInterval(iv); return; }
    at++;
    document.querySelector('.wizard button[type=submit]').click();
    if (steps[at] === 'check') clearInterval(iv);
  }, 50);
})();
