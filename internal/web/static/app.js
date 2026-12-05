'use strict';
/*
 * ProxyDNS Manager frontend.
 * No external dependencies, no inline scripts (strict CSP).
 * All dynamic text is inserted via textContent – never innerHTML – to rule out XSS.
 */
(() => {
  const S = {
    info: null,       // /api/info
    user: null,       // logged-in user
    csrf: '',         // session-bound CSRF token (server mode)
    token: '',        // bearer token (desktop mode, kept in memory only)
    mfaPending: false,
    configured: false, // DNS + proxy set up; false = setup mode (only the wizard)
    wizard: null,      // draft of the setup wizard (memory only)
    lang: 'de',
    dict: {},
    fallback: {},
  };
  const LANGS = ['de', 'en'];

  // ---------------------------------------------------------------- helpers

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'value') el.value = v;
      else if (k === 'checked') el.checked = !!v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  /**
   * Replaces the children of el. Unlike el.replaceChildren(), null/undefined/false
   * are skipped and arrays are flattened (same rules as h()); the native method
   * would render them as the text "null" or "[object …]".
   */
  function mount(el, ...kids) {
    el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
  }

  function t(key, vars) {
    let s = S.dict[key] ?? S.fallback[key] ?? key;
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.split('{' + k + '}').join(String(v));
    return s;
  }

  function errText(err) {
    // Unexpected client-side errors (bugs) show their real message instead of a generic text.
    if (err && !err.code && err.message) return t('err.client', { msg: err.message });
    const code = err && err.code ? err.code : 'internal';
    const key = 'err.' + code;
    const msg = (S.dict[key] ?? S.fallback[key]) ? t(key) : t('err.unknown', { code });
    return err && err.detail ? msg + ' (' + err.detail + ')' : msg;
  }

  function storageGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
  function storageSet(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } }

  function toast(msg, kind = 'ok') {
    const el = h('div', { class: 'toast ' + kind, text: msg });
    document.getElementById('toasts').append(el);
    setTimeout(() => el.remove(), kind === 'ok' ? 4000 : 8000);
  }

  function fmtTime(ts) {
    return new Date(ts * 1000).toLocaleString(S.lang === 'de' ? 'de-DE' : 'en-GB');
  }

  /** Button that needs two clicks (no browser dialogs, works in every WebView). */
  function confirmButton(label, armedLabel, onConfirm, cls = 'danger small') {
    let armed = false;
    let timer = null;
    const btn = h('button', { type: 'button', class: cls, text: label });
    btn.addEventListener('click', async () => {
      if (!armed) {
        armed = true;
        btn.textContent = armedLabel;
        btn.classList.add('armed');
        timer = setTimeout(() => { armed = false; btn.textContent = label; btn.classList.remove('armed'); }, 4000);
        return;
      }
      clearTimeout(timer);
      btn.disabled = true;
      try { await onConfirm(); } finally { btn.disabled = false; }
    });
    return btn;
  }

  function field(labelKey, input, hintKey, hintVars) {
    return h('label', { class: 'field' },
      h('span', { text: t(labelKey) }),
      input,
      hintKey ? h('small', { text: t(hintKey, hintVars) }) : null);
  }

  // Required-field marker (*). Inputs get aria-required; HTML `required` is
  // set separately where the browser should enforce it.
  function reqMark() { return h('span', { class: 'req', 'aria-hidden': 'true', text: ' *' }); }

  function reqField(labelKey, input, hintKey, hintVars) {
    input.setAttribute('aria-required', 'true');
    const el = field(labelKey, input, hintKey, hintVars);
    el.firstChild.append(reqMark());
    return el;
  }

  function reqNote() { return h('p', { class: 'muted small', text: t('common.required_note') }); }

  // Grouped section: small title above a rounded group (Apple grouped form).
  function group(title, ...kids) {
    return h('section', { class: 'group' },
      title ? h('h2', { class: 'group-title', text: title }) : null,
      h('div', { class: 'card' }, ...kids));
  }

  // On/off switch for settings that enable a whole feature.
  function switchField(labelKey, input) {
    input.setAttribute('role', 'switch');
    const el = check(labelKey, input);
    el.classList.add('switch');
    return el;
  }

  // Collapsible section (<details>), closed by default.
  function collapsible(summaryText, ...kids) {
    return h('details', { class: 'collapsible' }, h('summary', { text: summaryText }), ...kids);
  }

  function check(labelKey, input) {
    return h('label', { class: 'check' }, input, h('span', { text: t(labelKey) }));
  }

  function alertBox(kind, text) { return h('div', { class: 'alert ' + kind, text }); }

  /** Runs an async form action with button state and error display. */
  async function busy(btn, errBox, fn) {
    if (btn) btn.disabled = true;
    if (errBox) errBox.replaceChildren();
    try {
      await fn();
    } catch (e) {
      if (errBox) errBox.replaceChildren(alertBox('err', errText(e)));
      else toast(errText(e), 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // -------------------------------------------------------------------- API

  async function api(method, path, body) {
    const headers = { 'X-ProxyDNS-Request': '1', Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (S.csrf) headers['X-CSRF-Token'] = S.csrf;
    if (S.token) headers.Authorization = 'Bearer ' + S.token;
    let res;
    try {
      res = await fetch(path, {
        method, headers, credentials: 'same-origin', cache: 'no-store',
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    } catch {
      const e = new Error('network'); e.code = 'network'; throw e;
    }
    let data = null;
    try { data = await res.json(); } catch { /* empty body */ }
    if (!res.ok) {
      const e = new Error((data && data.error) || 'http_' + res.status);
      e.code = (data && data.error) || 'http_' + res.status;
      e.detail = data && data.detail;
      e.status = res.status;
      e.data = data;
      if (res.status === 401 && e.code === 'unauthorized' && S.user) {
        clearSession();
        toast(t('err.session_expired'), 'err');
        go('login');
      } else if (res.status === 409 && e.code === 'setup_incomplete' && S.user && S.configured) {
        // configuration was removed in the meantime -> back to setup mode
        S.configured = false;
        setTimeout(render, 0);
      }
      throw e;
    }
    return data;
  }

  function setSession(me) {
    S.user = me.user || null;
    S.configured = !!me.configured;
    if (me.csrf) S.csrf = me.csrf;
    if (me.token) S.token = me.token;
    S.mfaPending = false;
  }

  function clearSession() {
    S.user = null; S.csrf = ''; S.token = ''; S.mfaPending = false; S.configured = false; S.wizard = null;
  }

  // ------------------------------------------------------------------- i18n

  async function loadLang(lang) {
    const get = async (l) => (await fetch('/i18n/' + l + '.json', { cache: 'no-cache' })).json();
    if (!Object.keys(S.fallback).length) S.fallback = await get('de');
    S.dict = lang === 'de' ? S.fallback : await get(lang);
    S.lang = lang;
    document.documentElement.lang = lang;
    storageSet('proxydns.lang', lang);
  }

  function pickLang() {
    const saved = storageGet('proxydns.lang');
    if (LANGS.includes(saved)) return saved;
    const nav = (navigator.language || 'de').slice(0, 2).toLowerCase();
    return LANGS.includes(nav) ? nav : 'en';
  }

  // ---------------------------------------------------------------- routing

  function parseHash() {
    const raw = location.hash.replace(/^#\/?/, '');
    const [path, query] = raw.split('?');
    return { page: path || '', params: new URLSearchParams(query || '') };
  }

  function go(page) {
    if (parseHash().page === page) render();
    else location.hash = '#/' + page;
  }

  const PAGES = {
    entries: { render: pageEntries, nav: 'nav.entries' },
    new: { render: pageNew, nav: 'nav.new' },
    settings: { render: pageSettings, nav: 'nav.settings', admin: true },
    wizard: { render: pageWizard, admin: true, setup: true }, // no nav item
    users: { render: pageUsers, nav: 'nav.users', admin: true },
    audit: { render: pageAudit, nav: 'nav.audit', admin: true },
    account: { render: pageAccount, nav: 'nav.account' },
  };

  // Pages the current user may open. In setup mode (DNS/proxy not yet
  // configured) only pages marked `setup` are reachable (admins: wizard).
  function allowedPages() {
    return Object.keys(PAGES).filter((k) => {
      const d = PAGES[k];
      if (d.admin && S.user.role !== 'admin') return false;
      return S.configured || d.setup;
    });
  }

  function render() {
    const { page, params } = parseHash();
    const main = document.getElementById('app');
    if (S.info.setupRequired) { renderTopbar(null); return pageSetup(main, params); }
    if (S.mfaPending) { renderTopbar(null); return pageMFA(main); }
    if (!S.user) { renderTopbar(null); return pageLogin(main, params); }
    let key = page;
    if (!allowedPages().includes(key)) {
      // setup mode: admins are kept in the wizard, users see a notice
      key = S.configured ? 'entries' : (S.user.role === 'admin' ? 'wizard' : null);
      const target = key || 'pending';
      if (page !== target) location.replace('#/' + target);
    }
    if (key !== 'wizard') S.wizard = null;
    renderTopbar(key || 'pending');
    const renderPage = key ? PAGES[key].render : pageSetupPending;
    main.replaceChildren(h('p', { class: 'muted', text: t('common.loading') }));
    Promise.resolve(renderPage(main, params)).catch((e) => {
      main.replaceChildren(alertBox('err', errText(e)));
    });
  }

  function langSelect() {
    const sel = h('select', { 'aria-label': t('common.language'), onchange: async () => { await loadLang(sel.value); render(); } },
      LANGS.map((l) => h('option', { value: l, text: l.toUpperCase() })));
    sel.value = S.lang;
    sel.classList.add('compact');
    return sel;
  }

  // Logged in: sidebar (macOS style, becomes a top bar on narrow windows).
  // Logged out (login, setup, MFA): slim top bar with brand and language.
  function renderTopbar(active) {
    const bar = document.getElementById('topbar');
    const side = document.getElementById('sidebar');
    const withSidebar = !!(S.user && active);
    document.body.classList.toggle('has-sidebar', withSidebar);
    bar.hidden = withSidebar;
    side.hidden = !withSidebar;
    const brand = (label) => h('div', { class: 'brand' }, h('span', { class: 'logo', 'aria-hidden': 'true' }), h('span', { text: label }));
    if (!withSidebar) {
      mount(bar, brand('ProxyDNS Manager'), h('div', { class: 'spacer' }), langSelect());
      side.replaceChildren();
      return;
    }
    // no navigation during initial setup – the wizard is the only page
    const nav = S.configured
      ? h('nav', { 'aria-label': t('nav.main') }, allowedPages().filter((k) => PAGES[k].nav).map((k) => h('a', {
        href: '#/' + k, class: 'nav-item' + (k === active ? ' active' : ''), 'aria-current': k === active ? 'page' : null,
      }, h('span', { class: 'ico ico-' + k, 'aria-hidden': 'true' }), h('span', { text: t(PAGES[k].nav) }))))
      : h('p', { class: 'side-note', text: t('nav.setup_mode') });
    const admin = S.user.role === 'admin';
    mount(side,
      brand('ProxyDNS'),
      nav,
      h('div', { class: 'side-foot' },
        h('div', { class: 'who' },
          h('span', { class: 'avatar', 'aria-hidden': 'true', text: S.user.username.slice(0, 1).toUpperCase() }),
          h('div', { class: 'who-text' },
            h('div', { class: 'who-name', text: S.user.username }),
            h('div', { class: 'who-role', text: t(admin ? 'users.role_admin' : 'users.role_user') }))),
        h('div', { class: 'row' },
          langSelect(),
          h('button', { type: 'button', class: 'small', text: t('nav.logout'), onclick: logout }))));
  }

  async function logout() {
    try { await api('POST', '/api/auth/logout'); } catch { /* ignore */ }
    clearSession();
    go('login');
  }

  // ------------------------------------------------------------ auth pages

  function pageSetup(main, params) {
    const err = h('div');
    const token = h('input', { type: 'text', autocomplete: 'off', class: 'mono', value: params.get('token') || '' });
    const user = h('input', { type: 'text', autocomplete: 'username', value: 'admin', required: true });
    const pw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 12 });
    const pw2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
    const btn = h('button', { class: 'primary', type: 'submit', text: t('setup.submit') });
    const form = h('form', { class: 'card narrow' },
      h('h1', { text: t('setup.title') }),
      h('p', { class: 'muted', text: t(S.info.setupNeedsCode ? 'setup.intro_server' : 'setup.intro_desktop') }),
      err,
      S.info.setupNeedsCode ? field('setup.code', token, 'setup.code_hint') : null,
      field('common.username', user, 'users.username_hint'),
      field('common.password', pw, 'common.password_hint'),
      field('account.password_repeat', pw2),
      h('div', { class: 'row end' }, btn));
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      if (pw.value !== pw2.value) { err.replaceChildren(alertBox('err', t('err.password_mismatch'))); return; }
      busy(btn, err, async () => {
        const me = await api('POST', '/api/setup', { token: token.value.trim(), username: user.value.trim(), password: pw.value });
        setSession(me);
        S.info.setupRequired = false;
        toast(t('setup.done'));
        history.replaceState(null, '', '#/wizard');
        render();
      });
    });
    main.replaceChildren(form);
  }

  function pageLogin(main, params) {
    const err = h('div');
    if (params.get('error')) err.append(alertBox('err', errText({ code: params.get('error') })));
    const user = h('input', { type: 'text', autocomplete: 'username', required: true, autofocus: true });
    const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true });
    const btn = h('button', { class: 'primary', type: 'submit', text: t('login.submit') });
    const oidc = S.info.oidc && S.info.oidc.enabled
      ? [h('div', { class: 'divider', text: t('login.or') }),
        h('a', { class: 'btn oidc-btn', href: '/api/auth/oidc/start', text: S.info.oidc.label || t('login.oidc') })]
      : null;
    const form = h('form', { class: 'card narrow' },
      h('h1', { text: t('login.title') }),
      err,
      field('common.username', user),
      field('common.password', pw),
      h('div', { class: 'row end' }, btn),
      oidc);
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      busy(btn, err, async () => {
        const res = await api('POST', '/api/auth/login', { username: user.value.trim(), password: pw.value });
        pw.value = '';
        if (res.mfaRequired) {
          S.csrf = res.csrf || '';
          S.token = res.token || '';
          S.mfaPending = true;
        } else {
          setSession(res);
        }
        history.replaceState(null, '', '#/entries');
        render();
      });
    });
    main.replaceChildren(form);
    user.focus();
  }

  function pageMFA(main) {
    const err = h('div');
    const code = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9 ]{6,7}', maxlength: 7, required: true, class: 'mono' });
    const btn = h('button', { class: 'primary', type: 'submit', text: t('mfa.submit') });
    const cancel = h('button', { type: 'button', text: t('common.cancel'), onclick: logout });
    const form = h('form', { class: 'card narrow' },
      h('h1', { text: t('mfa.title') }),
      h('p', { class: 'muted', text: t('mfa.intro') }),
      err,
      field('mfa.code', code),
      h('div', { class: 'row end' }, cancel, btn));
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      busy(btn, err, async () => {
        try {
          setSession(await api('POST', '/api/auth/totp', { code: code.value }));
        } catch (e) {
          if (e.code === 'mfa_too_many' || e.code === 'unauthorized') { clearSession(); }
          throw e;
        }
        history.replaceState(null, '', '#/entries');
        render();
      });
    });
    main.replaceChildren(form);
    code.focus();
  }

  // Shown to non-admins while DNS/proxy are not configured yet.
  function pageSetupPending(main) {
    main.replaceChildren(h('div', { class: 'card narrow' },
      h('h1', { text: t('pending.title') }),
      h('p', { class: 'muted', text: t('pending.text') })));
  }

  // --------------------------------------------------------------- entries

  const ENTRIES_PAGE_SIZES = [10, 25, 50, 100, 0]; // 0 = all; first is the default
  const ENTRIES_PAGE_SIZE_KEY = 'proxydns.entries.pageSize';

  async function pageEntries(main) {
    const data = await api('GET', '/api/entries');
    const search = h('input', { type: 'text', placeholder: t('entries.search'), 'aria-label': t('entries.search') });
    search.style.maxWidth = '320px';
    const tbody = h('tbody');
    const count = h('span', { class: 'muted small' });

    const names = { dns: providerShort(data.dnsProvider), proxy: providerShort(data.proxyProvider) };
    const errors = [];
    for (const [backend, info] of Object.entries(data.errors || {})) {
      errors.push(alertBox('err', t('entries.backend_error', { backend: providerShort(backend) }) + ': ' + errText({ code: info.code, detail: info.detail })));
    }

    function status(e) {
      if (e.proxy && e.dnsIps.length && e.pointsToNpm) return h('span', { class: 'badge ok', text: t('entries.status_ok') });
      if (e.proxy && e.dnsIps.length) return h('span', { class: 'badge warn', text: t('entries.status_other_ip', names) });
      if (e.proxy) return h('span', { class: 'badge warn', text: t('entries.status_proxy_only') });
      return h('span', { class: 'badge', text: t('entries.status_dns_only') });
    }

    function row(e) {
      const p = e.proxy;
      const opts = [];
      if (p) {
        if (!p.enabled) opts.push(h('span', { class: 'badge err', text: t('entries.disabled') }));
        if (p.sslForced) opts.push(h('span', { class: 'badge', text: 'Force SSL' }));
        if (p.http2) opts.push(h('span', { class: 'badge', text: 'HTTP/2' }));
        if (p.hsts) opts.push(h('span', { class: 'badge', text: 'HSTS' }));
        if (p.websocket) opts.push(h('span', { class: 'badge', text: 'WebSocket' }));
        if (p.blockExploits) opts.push(h('span', { class: 'badge', text: t('entries.block_exploits_short') }));
        if (p.caching) opts.push(h('span', { class: 'badge', text: 'Cache' }));
        if (p.accessList) opts.push(h('span', { class: 'badge', text: '🔒 ' + p.accessList }));
      }
      const scheme = p && p.certificate ? 'https://' : 'http://';
      // data-label: column name shown when the table is stacked on narrow windows
      const L = (k) => t('entries.' + k, names);
      return h('tr', {},
        h('td', { 'data-label': L('domain') }, h('a', { href: scheme + e.domain, target: '_blank', rel: 'noopener noreferrer', text: e.domain })),
        h('td', { class: 'mono nowrap', 'data-label': L('dns'), text: e.dnsIps.join(', ') || '–' }),
        // target with the certificate as secondary line (keeps the table narrow)
        h('td', { 'data-label': L('target') }, p ? h('div', {},
          h('div', { class: 'mono', text: p.forwardScheme + '://' + p.forwardHost + ':' + p.forwardPort }),
          h('div', { class: 'muted small', text: (p.certificate ? '🔒 ' + p.certificate : t('entries.no_cert')) })) : '–'),
        h('td', { 'data-label': L('options') }, opts.length ? h('div', { class: 'badges' }, opts) : null),
        h('td', { class: 'nowrap', 'data-label': L('status') }, status(e)));
    }

    // paging: page size is remembered in the browser; 0 = all
    let pageSize = parseInt(storageGet(ENTRIES_PAGE_SIZE_KEY), 10);
    if (!ENTRIES_PAGE_SIZES.includes(pageSize)) pageSize = ENTRIES_PAGE_SIZES[0];
    let page = 0;
    const sizeSel = h('select', { class: 'compact', 'aria-label': t('entries.per_page') },
      ENTRIES_PAGE_SIZES.map((n) => h('option', { value: String(n), text: n ? String(n) : t('entries.per_page_all') })));
    sizeSel.value = String(pageSize);
    sizeSel.addEventListener('change', () => {
      pageSize = parseInt(sizeSel.value, 10) || 0;
      storageSet(ENTRIES_PAGE_SIZE_KEY, String(pageSize));
      page = 0;
      fill();
    });
    const card = h('div', { class: 'card' });
    // bottom buttons scroll back to the top of the list, so the new page starts at its first entry
    const pagerButtons = (toTop) => {
      const go = (d) => { page += d; fill(); if (toTop) card.scrollIntoView({ block: 'start' }); };
      const prev = h('button', { type: 'button', class: 'small', text: '←', 'aria-label': t('entries.prev_page'), onclick: () => go(-1) });
      const next = h('button', { type: 'button', class: 'small', text: '→', 'aria-label': t('entries.next_page'), onclick: () => go(1) });
      return { prev, next };
    };
    const topNav = pagerButtons(false);
    const bottomNav = pagerButtons(true);
    const bottomCount = h('span', { class: 'muted small' });
    const bottomRow = h('div', { class: 'row end' }, bottomCount, bottomNav.prev, bottomNav.next);

    function fill() {
      const q = search.value.trim().toLowerCase();
      const list = data.entries.filter((e) => !q || e.domain.includes(q) || (e.proxy && e.proxy.forwardHost.toLowerCase().includes(q)));
      const pages = pageSize ? Math.max(1, Math.ceil(list.length / pageSize)) : 1;
      page = Math.min(Math.max(0, page), pages - 1);
      const from = pageSize ? page * pageSize : 0;
      const shown = pageSize ? list.slice(from, from + pageSize) : list;
      tbody.replaceChildren(...(shown.length ? shown.map(row) : [h('tr', {}, h('td', { colspan: 5, class: 'muted center', text: t('entries.empty') }))]));
      const text = pages > 1
        ? t('entries.range', { from: from + 1, to: from + shown.length, n: list.length })
        : t('entries.count', { n: list.length, total: data.entries.length });
      count.textContent = text;
      bottomCount.textContent = text;
      for (const nav of [topNav, bottomNav]) {
        nav.prev.disabled = page === 0;
        nav.next.disabled = page >= pages - 1;
        nav.prev.hidden = nav.next.hidden = pages <= 1;
      }
      bottomRow.hidden = pages <= 1;
    }
    search.addEventListener('input', () => { page = 0; fill(); });
    fill();

    mount(main,
      h('div', { class: 'page-head' },
        h('h1', { text: t('entries.title') }), h('div', { class: 'spacer' }),
        h('button', { type: 'button', text: t('common.refresh'), onclick: () => render() }),
        h('a', { class: 'btn primary', href: '#/new', text: '+ ' + t('nav.new') })),
      errors,
      data.targetIp ? null : alertBox('warn', t('entries.no_target_ip')),
      card);
    mount(card,
      h('div', { class: 'row' }, search, h('div', { class: 'spacer' }),
        h('label', { class: 'row muted small' }, t('entries.per_page'), sizeSel),
        count, topNav.prev, topNav.next),
      h('div', { class: 'table-wrap' }, h('table', { class: 'stack' },
        h('thead', {}, h('tr', {}, ['entries.domain', 'entries.dns', 'entries.target', 'entries.options', 'entries.status'].map((k) => h('th', { text: t(k, names) })))),
        tbody)),
      bottomRow);
  }

  // ------------------------------------------------------------- new entry

  async function pageNew(main) {
    const opt = await api('GET', '/api/entries/options');
    const err = h('div');

    const domain = h('input', { type: 'text', required: true, placeholder: opt.allowedDomains.length ? 'app.' + opt.allowedDomains[0] : 'app.home.lan', autocomplete: 'off', spellcheck: 'false' });
    const scheme = h('select', {}, h('option', { value: 'http', text: 'http' }), h('option', { value: 'https', text: 'https' }));
    const fhost = h('input', { type: 'text', required: true, placeholder: '192.168.1.20', autocomplete: 'off', spellcheck: 'false' });
    const fport = h('input', { type: 'number', required: true, min: 1, max: 65535, placeholder: '8080' });

    const cert = h('select', {}, h('option', { value: '0', text: t('new.no_cert') }),
      opt.certificates.map((c) => h('option', { value: c.id, text: c.name + (c.expires ? ' (' + t('new.expires') + ' ' + c.expires.slice(0, 10) + ')' : '') })));
    const access = h('select', {}, h('option', { value: '0', text: t('new.public') }),
      opt.accessLists.map((a) => h('option', { value: a.id, text: a.name })));

    const cb = (checked) => h('input', { type: 'checkbox', checked });
    const caching = cb(false);
    const blockExploits = cb(true);
    const websocket = cb(true);
    const sslForced = cb(true);
    const http2 = cb(true);
    const hsts = cb(false);
    const hstsSub = cb(false);
    const sslChecks = [sslForced, http2, hsts, hstsSub];

    const advanced = opt.canAdvanced ? h('textarea', { spellcheck: 'false', placeholder: '# nginx' }) : null;

    // Route preview: request → DNS → proxy → target.
    const preview = h('div', { class: 'route', role: 'group', 'aria-label': t('new.route_label') });
    function updatePreview() {
      const d = domain.value.trim().toLowerCase() || '…';
      const target = (scheme.value) + '://' + (fhost.value.trim() || '…') + ':' + (fport.value || '…');
      const step = (label, value) => h('div', { class: 'route-step' },
        h('span', { class: 'route-label', text: label }),
        h('span', { class: 'route-value mono', text: value }));
      const arrow = () => h('span', { class: 'route-arrow', 'aria-hidden': 'true', text: '→' });
      preview.replaceChildren(
        step(t('new.route_request'), (cert.value !== '0' ? 'https' : 'http') + '://' + d), arrow(),
        step(providerShort(opt.dnsProvider), d + ' → ' + (opt.targetIp || '?')), arrow(),
        step(providerShort(opt.proxyProvider), t(cert.value !== '0' ? 'new.route_ssl' : 'new.route_nossl')), arrow(),
        step(t('new.route_target'), target));
    }
    function updateSSL() {
      const has = cert.value !== '0';
      for (const c of sslChecks) {
        c.disabled = !has;
        c.closest('label').classList.toggle('disabled', !has);
      }
      hstsSub.disabled = !has || !hsts.checked;
      hstsSub.closest('label').classList.toggle('disabled', hstsSub.disabled);
      updatePreview();
    }

    // custom locations
    const locBox = h('div');
    const locations = [];
    function addLocation() {
      const l = {
        path: h('input', { type: 'text', placeholder: '/api', spellcheck: 'false' }),
        scheme: h('select', {}, h('option', { value: 'http', text: 'http' }), h('option', { value: 'https', text: 'https' })),
        host: h('input', { type: 'text', placeholder: '192.168.1.21', spellcheck: 'false' }),
        port: h('input', { type: 'number', min: 1, max: 65535, placeholder: '80' }),
        adv: opt.canAdvanced ? h('textarea', { spellcheck: 'false', placeholder: '# nginx' }) : null,
      };
      const box = h('div', { class: 'location' },
        h('div', { class: 'grid2' },
          reqField('new.loc_path', l.path),
          field('new.forward_scheme', l.scheme),
          reqField('new.forward_host', l.host),
          reqField('new.forward_port', l.port)),
        l.adv ? collapsible(t('new.advanced'), l.adv) : null,
        h('div', { class: 'row end' }, h('button', {
          type: 'button', class: 'danger small', text: t('common.remove'),
          onclick: () => { locations.splice(locations.indexOf(l), 1); box.remove(); },
        })));
      locations.push(l);
      locBox.append(box);
    }

    for (const el of [domain, fhost, fport, scheme]) el.addEventListener('input', updatePreview);
    cert.addEventListener('change', updateSSL);
    hsts.addEventListener('change', updateSSL);

    const btn = h('button', { class: 'primary', type: 'submit', text: t('new.submit') });
    const form = h('form', {},
      h('h1', { text: t('new.title') }),
      reqNote(),
      err,
      group(t('new.section_domain'),
        reqField('new.domain', domain, opt.allowedDomains.length ? 'new.domain_hint_allowed' : 'new.domain_hint', { list: opt.allowedDomains.join(', '), dns: providerShort(opt.dnsProvider), proxy: providerShort(opt.proxyProvider) })),
      group(t('new.section_target'),
        h('div', { class: 'grid2' },
          field('new.forward_scheme', scheme),
          reqField('new.forward_host', fhost, 'new.forward_host_hint'),
          reqField('new.forward_port', fport)),
        preview),
      h('div', { class: 'grid2' },
        group(t('new.section_options'),
          check('new.caching', caching),
          check('new.block_exploits', blockExploits),
          check('new.websocket', websocket),
          field('new.access_list', access)),
        group('SSL',
          field('new.certificate', cert, 'new.certificate_hint'),
          check('new.ssl_forced', sslForced),
          check('new.http2', http2),
          check('new.hsts', hsts),
          check('new.hsts_sub', hstsSub))),
      group(t('new.section_locations'),
        locBox,
        h('button', { type: 'button', class: 'small', text: '+ ' + t('new.add_location'), onclick: addLocation })),
      advanced ? group(null,
        collapsible(t('new.advanced'),
          alertBox('warn', t('new.advanced_warning')),
          advanced)) : null,
      h('div', { class: 'row end' }, h('a', { class: 'btn', href: '#/entries', text: t('common.cancel') }), btn));

    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const body = {
        domain: domain.value.trim(),
        forwardScheme: scheme.value,
        forwardHost: fhost.value.trim(),
        forwardPort: parseInt(fport.value, 10) || 0,
        certificateId: parseInt(cert.value, 10) || 0,
        sslForced: sslForced.checked,
        http2Support: http2.checked,
        hstsEnabled: hsts.checked,
        hstsSubdomains: hstsSub.checked,
        blockExploits: blockExploits.checked,
        cachingEnabled: caching.checked,
        websocket: websocket.checked,
        accessListId: parseInt(access.value, 10) || 0,
        advancedConfig: advanced ? advanced.value : '',
        locations: locations.map((l) => ({
          path: l.path.value.trim(),
          forwardScheme: l.scheme.value,
          forwardHost: l.host.value.trim(),
          forwardPort: parseInt(l.port.value, 10) || 0,
          advancedConfig: l.adv ? l.adv.value : '',
        })),
      };
      busy(btn, err, async () => {
        const res = await api('POST', '/api/entries', body);
        toast(t('new.created', { domain: res.domain }));
        // only reported by DNS servers that can flush their cache (Pi-hole)
        if (res.dnsCacheFlushed === false) toast(t('new.cache_hint'), 'warn');
        go('entries');
      }).then(() => { if (err.childElementCount) err.scrollIntoView({ behavior: 'smooth' }); });
    });

    main.replaceChildren(form);
    updateSSL();
  }

  // -------------------------------------------------------------- providers

  // Form fields of every selectable provider. Which providers exist and which
  // are available is decided by the server (GET /api/settings).
  const PROVIDER_FORMS = {
    pihole: {
      short: 'Pi-hole',
      fields: [
        { key: 'piholeUrl', label: 'settings.url', type: 'text', ph: 'https://pi.hole', hint: 'settings.pihole_url_hint', req: true },
        { key: 'piholePassword', label: 'settings.pihole_password', type: 'secret', hint: 'settings.pihole_password_hint', req: true },
        { key: 'piholeCaPem', label: 'settings.ca_pem', type: 'pem', hint: 'settings.ca_pem_hint_pihole' },
      ],
    },
    npm: {
      short: 'NPM',
      fields: [
        { key: 'npmUrl', label: 'settings.url', type: 'text', ph: 'https://npm.home.lan:81', hint: 'settings.npm_url_hint', req: true },
        { key: 'npmEmail', label: 'settings.npm_email', type: 'text', ph: 'api@home.lan', hint: 'settings.npm_email_hint', req: true },
        { key: 'npmPassword', label: 'common.password', type: 'secret', req: true },
        { key: 'npmCaPem', label: 'settings.ca_pem', type: 'pem', hint: 'settings.ca_pem_hint' },
        { key: 'npmTargetIp', label: 'settings.target_ip', type: 'text', ph: '192.168.1.5', hint: 'settings.target_ip_hint', req: true },
      ],
    },
  };
  const SETTING_KEYS = ['allowedDomains', 'dnsFlushCache', 'oidcEnabled', 'oidcIssuer', 'oidcClientId', 'oidcRedirectUrl', 'oidcButtonLabel'];

  function providerShort(id) { return PROVIDER_FORMS[id] ? PROVIDER_FORMS[id].short : id; }

  function secretInput(isSet) {
    return h('input', { type: 'password', autocomplete: 'new-password', placeholder: isSet ? t('settings.secret_keep') : '' });
  }

  function secretBadge(isSet) {
    return h('span', { class: 'badge ' + (isSet ? 'ok' : 'warn'), text: t(isSet ? 'settings.secret_set' : 'settings.secret_unset') });
  }

  /**
   * Creates the inputs of a provider; they are registered in `inputs` by key.
   * The wizard hides the "not set" badge, it would contradict a typed password.
   */
  function providerFields(id, s, values, inputs, hideUnset = false) {
    return PROVIDER_FORMS[id].fields.map((d) => {
      let input;
      if (d.type === 'secret') input = secretInput(s[d.key + 'Set']);
      else if (d.type === 'pem') input = h('textarea', { spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----' });
      else input = h('input', { type: 'text', placeholder: d.ph || '', spellcheck: 'false', autocomplete: 'off' });
      input.value = values[d.key] ?? (d.type === 'secret' ? '' : s[d.key] || '');
      inputs[d.key] = input;
      const el = d.req ? reqField(d.label, input, d.hint) : field(d.label, input, d.hint);
      if (d.type === 'secret' && (s[d.key + 'Set'] || !hideUnset)) el.firstChild.append(' ', secretBadge(s[d.key + 'Set']));
      return el;
    });
  }

  function fieldDef(key) {
    for (const p of Object.values(PROVIDER_FORMS)) {
      const d = p.fields.find((x) => x.key === key);
      if (d) return d;
    }
    return null;
  }

  /** Text of a failed connection check. */
  function checkText(c) {
    return c.code === 'required_missing'
      ? t('err.required_missing') + ': ' + c.fields.map((k) => t((fieldDef(k) || { label: k }).label)).join(', ')
      : errText({ code: c.code, detail: c.detail });
  }

  /**
   * Request body of PUT /api/settings and POST /api/settings/check: entered
   * values, falling back to the loaded settings. Empty secrets are left out
   * (= keep the stored one).
   */
  function settingsBody(s, dns, proxy, values) {
    const body = { dnsProvider: dns, proxyProvider: proxy };
    for (const k of SETTING_KEYS) body[k] = values[k] ?? s[k];
    for (const p of Object.values(PROVIDER_FORMS)) {
      for (const d of p.fields) {
        if (d.type !== 'secret') body[d.key] = values[d.key] ?? s[d.key];
        else if (values[d.key]) body[d.key] = values[d.key];
      }
    }
    if (values.oidcClientSecret) body.oidcClientSecret = values.oidcClientSecret;
    return body;
  }

  // ----------------------------------------------------------- setup wizard

  const WIZARD_STEPS = ['dns', 'proxy', 'check'];

  // Shown on first start (until the configuration is verified) and when the
  // providers are changed later. Nothing is stored before "finish". The draft
  // (S.wizard) only lives in memory and is dropped when the page is left.
  async function pageWizard(main) {
    if (!S.wizard) {
      const s = await api('GET', '/api/settings');
      if (!S.user) return;
      S.wizard = S.wizard || { step: 'dns', s, dns: s.dnsProvider, proxy: s.proxyProvider, values: {}, invalid: [], error: null, run: 0 };
    }
    const w = S.wizard;
    const alive = () => S.wizard === w;
    const list = (kind) => (kind === 'dns' ? w.s.dnsProviders : w.s.proxyProviders);
    const name = (kind) => { const p = list(kind).find((x) => x.id === w[kind]); return p ? p.name : ''; };

    function keysOf(kind) {
      const keys = w[kind] ? PROVIDER_FORMS[w[kind]].fields.map((d) => d.key) : [];
      return kind === 'dns' ? [...keys, 'allowedDomains'] : keys;
    }

    /** Local validation of one step; the server validates again. */
    function validate(kind) {
      if (!w[kind]) { w.error = t('wizard.choose_required'); w.invalid = []; return false; }
      const value = (d) => String(w.values[d.key] ?? (d.type === 'secret' ? '' : w.s[d.key] || '')).trim();
      const defs = PROVIDER_FORMS[w[kind]].fields;
      const missing = defs.filter((d) => d.req && !value(d) && !(d.type === 'secret' && w.s[d.key + 'Set']));
      const url = defs.find((d) => d.key.endsWith('Url'));
      if (missing.length) {
        w.invalid = missing.map((d) => d.key);
        w.error = checkText({ code: 'required_missing', fields: w.invalid });
      } else if (url && !value(url).toLowerCase().startsWith('https://')) {
        w.invalid = [url.key];
        w.error = errText({ code: 'https_required' });
      } else {
        w.invalid = [];
        w.error = null;
        return true;
      }
      return false;
    }

    function open(step) { w.run++; w.step = step; draw(true); }

    function goTo(step, invalid, error) {
      w.invalid = invalid || [];
      w.error = error || null;
      open(step);
    }

    function header() {
      const cur = WIZARD_STEPS.indexOf(w.step);
      return h('ol', { class: 'steps', 'aria-label': t('wizard.steps') }, WIZARD_STEPS.map((k, i) => {
        const label = [
          h('span', { class: 'step-no', 'aria-hidden': 'true', text: i < cur ? '✓' : i + 1 }),
          h('span', { text: t('wizard.step_' + k) })];
        return h('li', { class: i < cur ? 'done' : (i === cur ? 'current' : null), 'aria-current': i === cur ? 'step' : null },
          i < cur ? h('button', { type: 'button', class: 'step', onclick: () => goTo(k) }, label) : h('span', { class: 'step' }, label));
      }));
    }

    function cancelButton() {
      return S.configured ? h('button', { type: 'button', text: t('common.cancel'), onclick: () => go('settings') }) : null;
    }

    // One tab per provider. As soon as one is chosen, the others are disabled
    // until the choice is revoked with "change selection".
    function tabs(kind) {
      const chosen = w[kind];
      return h('div', { class: 'tabs', role: 'tablist', 'aria-label': t('wizard.step_' + kind) }, list(kind).map((p) => {
        const usable = p.available && !!PROVIDER_FORMS[p.id];
        return h('button', {
          type: 'button', role: 'tab', class: 'tab', id: 'tab-' + p.id,
          'aria-selected': chosen === p.id ? 'true' : 'false', 'aria-controls': 'wizard-panel',
          disabled: !usable || (!!chosen && chosen !== p.id),
          onclick: () => { if (chosen) return; w[kind] = p.id; goTo(kind); },
        }, h('span', { text: (chosen === p.id ? '✓ ' : '') + p.name }),
        usable ? null : h('span', { class: 'badge', text: t('wizard.soon') }));
      }));
    }

    function changeSelection(kind) {
      // do not keep secrets typed for a provider that is no longer selected
      for (const d of PROVIDER_FORMS[w[kind]].fields) if (d.type === 'secret') delete w.values[d.key];
      w[kind] = '';
      goTo(kind);
    }

    function drawProvider(kind, focus) {
      const inputs = {};
      const chosen = w[kind];
      let panel;
      if (chosen) {
        panel = [reqNote(), providerFields(chosen, w.s, w.values, inputs, true)];
        if (kind === 'dns') {
          inputs.allowedDomains = h('input', { type: 'text', placeholder: 'home.lan', spellcheck: 'false', value: w.values.allowedDomains ?? w.s.allowedDomains });
          panel.push(field('settings.allowed_domains', inputs.allowedDomains, 'settings.allowed_domains_hint'));
        }
      } else {
        panel = h('p', { class: 'muted', text: t('wizard.choose') });
      }
      for (const [k, input] of Object.entries(inputs)) {
        input.addEventListener('input', () => { w.values[k] = input.value; input.removeAttribute('aria-invalid'); });
        if (w.invalid.includes(k)) input.setAttribute('aria-invalid', 'true');
      }
      const prev = WIZARD_STEPS[WIZARD_STEPS.indexOf(kind) - 1];
      const next = WIZARD_STEPS[WIZARD_STEPS.indexOf(kind) + 1];
      const form = h('form', { class: 'card wizard', novalidate: true },
        h('h1', { text: t('wizard.title') }),
        header(),
        h('p', { class: 'muted', text: t('wizard.intro_' + kind) }),
        tabs(kind),
        h('div', { class: 'wizard-panel', id: 'wizard-panel', role: 'tabpanel', 'aria-labelledby': chosen ? 'tab-' + chosen : null },
          w.error ? alertBox('err', w.error) : null,
          panel),
        h('div', { class: 'row wizard-foot' },
          chosen ? h('button', { type: 'button', text: t('wizard.change'), onclick: () => changeSelection(kind) }) : null,
          h('div', { class: 'spacer' }),
          cancelButton(),
          prev ? h('button', { type: 'button', text: t('wizard.back'), onclick: () => goTo(prev) }) : null,
          h('button', { type: 'submit', class: 'primary', text: t('wizard.next'), disabled: !chosen })));
      form.addEventListener('submit', (ev) => {
        ev.preventDefault();
        if (validate(kind)) goTo(next);
        else draw(true);
      });
      mount(main, form);
      if (!focus) return;
      const target = form.querySelector('[aria-invalid=true]') || form.querySelector('.wizard-panel input') || form.querySelector('.tab:not(:disabled)');
      if (target) target.focus();
    }

    function drawCheck() {
      const run = ++w.run;
      const current = () => alive() && w.run === run && w.step === 'check';
      const err = h('div');
      const results = h('div', { class: 'checks', 'aria-live': 'polite' });
      const retry = h('button', { type: 'button', text: t('wizard.retry'), onclick: () => draw(true) });
      const finish = h('button', { type: 'button', class: 'primary', text: t('wizard.finish'), disabled: true });
      const back = h('button', { type: 'button', text: t('wizard.back'), onclick: () => goTo('proxy') });

      function row(kind, state) {
        return h('div', { class: 'check-row' },
          h('div', {}, h('div', { class: 'muted small', text: t('wizard.step_' + kind) }), h('strong', { text: name(kind) })),
          h('div', { class: 'check-result' }, state));
      }
      function show(checks) {
        mount(results, checks.map((c) => row(c.kind, c.ok
          ? h('span', { class: 'badge ok', text: t('settings.test_ok') + ' – ' + t('settings.test_count', { n: c.count }) })
          : [h('span', { class: 'badge err', text: t('wizard.failed') }),
            h('p', { class: 'small', text: checkText(c) }),
            h('button', { type: 'button', class: 'small', text: t('wizard.fix'), onclick: () => goTo(c.kind, c.fields, checkText(c)) })])));
      }
      function showError(e) {
        if (!current()) return;
        // a rejected value: open the step that contains the field
        const kind = ['dns', 'proxy'].find((k) => e.detail === k + 'Provider' || keysOf(k).includes(e.detail));
        if (e.status === 400 && kind) { goTo(kind, [e.detail], errText({ code: e.code })); return; }
        if (e.code === 'settings_check_failed' && e.data && e.data.checks) show(e.data.checks);
        else mount(results);
        mount(err, alertBox('err', errText({ code: e.code, message: e.message })));
      }
      const body = () => settingsBody(w.s, w.dns, w.proxy, w.values);

      async function check() {
        retry.disabled = true;
        mount(results, ['dns', 'proxy'].map((k) => row(k, h('span', { class: 'badge', text: t('settings.checking') }))));
        try {
          const r = await api('POST', '/api/settings/check', body());
          if (!current()) return;
          show(r.checks);
          finish.disabled = !r.ok;
          if (r.ok) finish.focus();
        } catch (e) {
          showError(e);
        } finally { retry.disabled = false; }
      }

      finish.addEventListener('click', async () => {
        mount(err);
        for (const b of [finish, retry, back]) b.disabled = true;
        finish.textContent = t('settings.checking');
        try {
          const res = await api('PUT', '/api/settings', body());
          if (!alive()) return;
          const wasConfigured = S.configured;
          S.configured = !!(res && res.configured);
          S.wizard = null;
          toast(t(!wasConfigured && S.configured ? 'settings.setup_complete' : 'settings.saved'));
          go('entries');
        } catch (e) {
          finish.textContent = t('wizard.finish');
          retry.disabled = false;
          back.disabled = false;
          showError(e);
        }
      });

      mount(main, h('div', { class: 'card wizard' },
        h('h1', { text: t('wizard.title') }),
        header(),
        h('p', { class: 'muted', text: t('wizard.intro_check') }),
        err,
        results,
        h('div', { class: 'row wizard-foot' },
          retry, h('div', { class: 'spacer' }), cancelButton(), back, finish)));
      return check();
    }

    function draw(focus) {
      if (!alive()) return;
      if (w.step === 'check') drawCheck();
      else drawProvider(w.step, focus);
    }
    draw(true);
  }

  // -------------------------------------------------------------- settings

  async function pageSettings(main) {
    const s = await api('GET', '/api/settings');
    const err = h('div');
    const text = (v, ph) => h('input', { type: 'text', value: v || '', placeholder: ph || '', spellcheck: 'false' });
    const f = {
      allowedDomains: text(s.allowedDomains, 'home.lan'),
      dnsFlushCache: h('input', { type: 'checkbox', checked: s.dnsFlushCache }),
      oidcEnabled: h('input', { type: 'checkbox', checked: s.oidcEnabled }),
      oidcIssuer: text(s.oidcIssuer, 'https://auth.home.lan/application/o/proxydns/'),
      oidcClientId: text(s.oidcClientId),
      oidcClientSecret: secretInput(s.oidcClientSecretSet),
      oidcRedirectUrl: text(s.oidcRedirectUrl || location.origin + '/api/auth/oidc/callback'),
      oidcButtonLabel: text(s.oidcButtonLabel, t('login.oidc')),
    };
    const selected = [s.dnsProvider, s.proxyProvider];
    const groups = selected.map((id) => providerFields(id, s, {}, f));
    // DNS server option: flush the cache after a record change (Pi-hole: restarts FTL)
    const dnsDef = s.dnsProviders.find((p) => p.id === s.dnsProvider);
    if (dnsDef && dnsDef.canFlushCache) {
      groups[0].push(switchField('settings.flush_cache', f.dnsFlushCache),
        h('p', { class: 'muted small', text: t('settings.flush_cache_hint') }));
    } else {
      delete f.dnsFlushCache;
    }
    const providerName = (id) => (s.dnsProviders.concat(s.proxyProviders).find((p) => p.id === id) || { name: id }).name;

    function testButton(target) {
      const out = h('span', { class: 'small' });
      const b = h('button', { type: 'button', class: 'small', text: t('settings.test') });
      b.addEventListener('click', async () => {
        b.disabled = true; out.replaceChildren(h('span', { class: 'muted', text: '…' }));
        try {
          const r = await api('POST', '/api/settings/test/' + target);
          out.replaceChildren(h('span', { class: 'badge ok', text: t('settings.test_ok') + (r.count !== undefined ? ' – ' + t('settings.test_count', { n: r.count }) : '') }));
        } catch (e) {
          out.replaceChildren(h('span', { class: 'badge err', text: errText(e) }));
        } finally { b.disabled = false; }
      });
      return h('div', { class: 'row' }, b, out, h('span', { class: 'muted small', text: t('settings.test_hint') }));
    }

    // per-backend result of the connection check that runs on save
    const checkBox = Object.fromEntries(selected.map((id) => [id, h('div')]));
    function showChecks(checks) {
      for (const [id, box] of Object.entries(checkBox)) {
        const c = (checks || []).find((x) => x.provider === id && !x.ok);
        if (!c) { box.replaceChildren(); continue; }
        box.replaceChildren(alertBox('err', checkText(c)));
        for (const k of c.fields) if (f[k]) f[k].setAttribute('aria-invalid', 'true');
      }
    }

    const btn = h('button', { class: 'primary', type: 'submit', text: t('common.save') });
    const form = h('form', {},
      h('div', { class: 'page-head' },
        h('h1', { text: t('settings.title') }), h('div', { class: 'spacer' }),
        h('a', { class: 'btn', href: '#/wizard', text: t('wizard.restart') })),
      reqNote(),
      err,
      selected.map((id, i) => group(providerName(id), checkBox[id], groups[i], testButton(id))),
      group(t('settings.section_security'),
        field('settings.allowed_domains', f.allowedDomains, 'settings.allowed_domains_hint')),
      s.oidcAvailable ? group('OIDC / SSO',
        switchField('settings.oidc_enabled', f.oidcEnabled),
        field('settings.oidc_issuer', f.oidcIssuer),
        h('div', { class: 'grid2' },
          field('settings.oidc_client_id', f.oidcClientId),
          h('label', { class: 'field' }, h('span', {}, t('settings.oidc_client_secret') + ' ', secretBadge(s.oidcClientSecretSet)), f.oidcClientSecret)),
        field('settings.oidc_redirect', f.oidcRedirectUrl, 'settings.oidc_redirect_hint'),
        field('settings.oidc_label', f.oidcButtonLabel),
        alertBox('info', t('settings.oidc_mapping')),
        testButton('oidc')) : null,
      h('div', { class: 'row end' }, btn));

    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const values = Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.type === 'checkbox' ? el.checked : el.value]));
      const body = settingsBody(s, s.dnsProvider, s.proxyProvider, values);
      for (const el of Object.values(f)) el.removeAttribute('aria-invalid');
      showChecks(null);
      btn.textContent = t('settings.checking');
      busy(btn, err, async () => {
        let res;
        try {
          res = await api('PUT', '/api/settings', body);
        } catch (e) {
          btn.textContent = t('common.save');
          if (e.detail && f[e.detail]) { f[e.detail].setAttribute('aria-invalid', 'true'); f[e.detail].focus(); e.detail = undefined; }
          if (e.code === 'settings_check_failed' && e.data) showChecks(e.data.checks);
          throw e;
        }
        const wasConfigured = S.configured;
        S.configured = !!(res && res.configured);
        toast(t(!wasConfigured && S.configured ? 'settings.setup_complete' : 'settings.saved'));
        render();
      }).then(() => { if (err.childElementCount) err.scrollIntoView({ behavior: 'smooth' }); });
    });
    main.replaceChildren(form);
  }

  // ------------------------------------------------------------------ users

  async function pageUsers(main) {
    const users = await api('GET', '/api/users');
    const err = h('div');
    const desktop = S.info.mode === 'desktop';
    const tbody = h('tbody');

    async function update(u, body, msg) {
      await api('PUT', '/api/users/' + u.id, body);
      toast(msg || t('common.saved'));
      render();
    }

    function editRow(u, tr) {
      const email = h('input', { type: 'email', value: u.email });
      const pw = h('input', { type: 'password', autocomplete: 'new-password', placeholder: t('users.password_keep') });
      const rerr = h('div');
      const save = h('button', { type: 'button', class: 'primary small', text: t('common.save') });
      save.addEventListener('click', () => busy(save, rerr, () => update(u, { email: email.value.trim(), password: pw.value || undefined })));
      const row = h('tr', { class: 'edit-row' }, h('td', { colspan: 6 },
        rerr,
        h('div', { class: 'grid2' },
          desktop ? null : field('common.email', email, 'users.email_hint'),
          field('users.new_password', pw, 'common.password_hint')),
        h('div', { class: 'row end' },
          h('button', { type: 'button', class: 'small', text: t('common.cancel'), onclick: () => row.remove() }),
          save)));
      tr.after(row);
    }

    for (const u of users) {
      const self = u.id === S.user.id;
      const role = h('select', { disabled: self }, h('option', { value: 'user', text: t('users.role_user') }), h('option', { value: 'admin', text: t('users.role_admin') }));
      role.value = u.role;
      role.addEventListener('change', () => update(u, { role: role.value }).catch((e) => { toast(errText(e), 'err'); role.value = u.role; }));
      const badges = [];
      if (u.disabled) badges.push(h('span', { class: 'badge err', text: t('users.disabled') }));
      if (u.locked) badges.push(h('span', { class: 'badge warn', text: t('users.locked') }));
      if (u.totpEnabled) badges.push(h('span', { class: 'badge ok', text: '2FA' }));
      if (u.oidcLinked) badges.push(h('span', { class: 'badge ok', text: 'OIDC' }));
      if (!u.hasPassword) badges.push(h('span', { class: 'badge', text: t('users.no_password') }));

      const actions = [];
      const tr = h('tr', {});
      actions.push(h('button', { type: 'button', class: 'small', text: t('common.edit'), onclick: () => editRow(u, tr) }));
      if (!self) actions.push(h('button', { type: 'button', class: 'small', text: t(u.disabled ? 'users.enable' : 'users.disable'), onclick: () => update(u, { disabled: !u.disabled }).catch((e) => toast(errText(e), 'err')) }));
      if (u.locked) actions.push(h('button', { type: 'button', class: 'small', text: t('users.unlock'), onclick: () => update(u, { unlock: true }) }));
      if (u.totpEnabled) actions.push(confirmButton(t('users.reset_mfa'), t('common.confirm'), async () => { await api('POST', '/api/users/' + u.id + '/reset-mfa'); toast(t('common.saved')); render(); }, 'small'));
      if (u.oidcLinked) actions.push(confirmButton(t('users.unlink_oidc'), t('common.confirm'), async () => { await api('POST', '/api/users/' + u.id + '/unlink-oidc'); toast(t('common.saved')); render(); }, 'small'));
      if (!self) actions.push(confirmButton(t('common.delete'), t('common.confirm_delete'), async () => {
        try { await api('DELETE', '/api/users/' + u.id); toast(t('users.deleted')); render(); } catch (e) { toast(errText(e), 'err'); }
      }));
      tr.append(
        h('td', {}, h('strong', { text: u.username }), self ? h('span', { class: 'muted small', text: ' (' + t('users.you') + ')' }) : null),
        h('td', { text: u.email || '–' }),
        h('td', {}, role),
        h('td', {}, badges),
        h('td', { class: 'small muted nowrap', text: fmtTime(u.createdAt) }),
        h('td', {}, h('div', { class: 'row' }, actions)));
      tbody.append(tr);
    }

    // create form
    const nu = h('input', { type: 'text', required: true, autocomplete: 'off' });
    const ne = h('input', { type: 'email', autocomplete: 'off' });
    const np = h('input', { type: 'password', autocomplete: 'new-password' });
    const nr = h('select', {}, h('option', { value: 'user', text: t('users.role_user') }), h('option', { value: 'admin', text: t('users.role_admin') }));
    const btn = h('button', { class: 'primary', type: 'submit', text: t('users.create') });
    const form = h('form', { class: 'group' },
      h('h2', { class: 'group-title', text: t('users.new') }),
      h('div', { class: 'card' },
        err,
        h('div', { class: 'grid2' },
          field('common.username', nu, 'users.username_hint'),
          field('users.role', nr),
          field('common.password', np, desktop ? 'common.password_hint' : 'users.password_optional_hint'),
          desktop ? null : field('common.email', ne, 'users.email_hint')),
        h('div', { class: 'row end' }, btn)));
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      busy(btn, err, async () => {
        await api('POST', '/api/users', { username: nu.value.trim(), email: ne.value.trim(), password: np.value, role: nr.value });
        toast(t('users.created'));
        render();
      });
    });

    mount(main,
      h('h1', { text: t('users.title') }),
      h('div', { class: 'card' }, h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['common.username', 'common.email', 'users.role', 'users.status', 'users.created_at', ''].map((k) => h('th', { text: k ? t(k) : '' })))),
        tbody))),
      form);
  }

  // ------------------------------------------------------------------ audit

  async function pageAudit(main, params) {
    const limit = 50;
    const offset = Math.max(0, parseInt(params.get('offset') || '0', 10) || 0);
    const [data, verify] = await Promise.all([
      api('GET', '/api/audit?limit=' + limit + '&offset=' + offset),
      api('GET', '/api/audit/verify'),
    ]);
    const integrity = verify.ok
      ? alertBox('ok', t('audit.integrity_ok', { n: verify.checked }))
      : alertBox('err', t('audit.integrity_broken', { id: verify.brokenAt }));
    const rows = data.entries.map((e) => h('tr', {},
      h('td', { class: 'nowrap small', text: fmtTime(e.ts) }),
      h('td', { text: e.username || '–' }),
      h('td', { class: 'mono small', text: e.ip }),
      h('td', { text: t('audit.action.' + e.action) === 'audit.action.' + e.action ? e.action : t('audit.action.' + e.action) }),
      h('td', { class: 'mono small', text: e.target }),
      h('td', {}, h('span', { class: 'badge ' + (e.success ? 'ok' : 'err'), text: t(e.success ? 'audit.success' : 'audit.failure') })),
      h('td', { class: 'mono small', text: e.details })));
    const nav = h('div', { class: 'row end' },
      h('span', { class: 'muted small', text: t('audit.range', { from: data.total ? offset + 1 : 0, to: offset + data.entries.length, total: data.total }) }),
      h('button', { type: 'button', class: 'small', disabled: offset === 0, text: '←', onclick: () => { location.hash = '#/audit?offset=' + Math.max(0, offset - limit); } }),
      h('button', { type: 'button', class: 'small', disabled: offset + limit >= data.total, text: '→', onclick: () => { location.hash = '#/audit?offset=' + (offset + limit); } }));
    mount(main,
      h('h1', { text: t('audit.title') }),
      integrity,
      h('div', { class: 'card' },
        h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, ['audit.time', 'common.username', 'audit.ip', 'audit.action', 'audit.target', 'audit.result', 'audit.details'].map((k) => h('th', { text: t(k) })))),
          h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: 7, class: 'muted center', text: t('audit.empty') }))))),
        nav));
  }

  // ---------------------------------------------------------------- account

  async function pageAccount(main) {
    const me = await api('GET', '/api/auth/me');
    S.user = me.user;
    const u = me.user;

    // password
    const perr = h('div');
    const cur = h('input', { type: 'password', autocomplete: 'current-password' });
    const n1 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
    const n2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
    const pbtn = h('button', { class: 'primary', type: 'submit', text: t('account.change_password') });
    const pform = h('form', { class: 'group' },
      h('h2', { class: 'group-title', text: t('account.password_title') }),
      h('div', { class: 'card' },
        perr,
        u.hasPassword ? field('account.current_password', cur) : alertBox('info', t('account.no_password_yet')),
        h('div', { class: 'grid2' }, field('account.new_password', n1, 'common.password_hint'), field('account.password_repeat', n2)),
        h('div', { class: 'row end' }, pbtn)));
    pform.addEventListener('submit', (ev) => {
      ev.preventDefault();
      if (n1.value !== n2.value) { perr.replaceChildren(alertBox('err', t('err.password_mismatch'))); return; }
      busy(pbtn, perr, async () => {
        await api('POST', '/api/account/password', { current: cur.value, new: n1.value });
        cur.value = n1.value = n2.value = '';
        toast(t('account.password_changed'));
        render();
      });
    });

    // TOTP
    const terr = h('div');
    const tinner = h('div', { class: 'card' }, terr);
    const tcard = h('section', { class: 'group' }, h('h2', { class: 'group-title', text: t('account.totp_title') }), tinner);
    if (u.totpEnabled) {
      const pw = h('input', { type: 'password', autocomplete: 'current-password' });
      const code = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, class: 'mono' });
      const b = h('button', { type: 'submit', class: 'danger', text: t('account.totp_disable') });
      const f = h('form', {},
        alertBox('ok', t('account.totp_active')),
        h('div', { class: 'grid2' }, u.hasPassword ? field('account.current_password', pw) : null, field('mfa.code', code)),
        h('div', { class: 'row end' }, b));
      f.addEventListener('submit', (ev) => {
        ev.preventDefault();
        busy(b, terr, async () => {
          await api('POST', '/api/account/totp/disable', { password: pw.value, code: code.value });
          toast(t('account.totp_disabled'));
          render();
        });
      });
      tinner.append(f);
    } else {
      const start = h('button', { type: 'button', class: 'primary', text: t('account.totp_setup') });
      const area = h('div');
      start.addEventListener('click', () => busy(start, terr, async () => {
        const r = await api('POST', '/api/account/totp/setup');
        const code = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, required: true, class: 'mono' });
        const b = h('button', { type: 'submit', class: 'primary', text: t('account.totp_enable') });
        const f = h('form', {},
          h('p', { text: t('account.totp_scan') }),
          h('img', { src: r.qr, alt: 'QR', class: 'qr' }),
          h('p', { class: 'small' }, t('account.totp_manual') + ' ', h('code', { text: r.secret })),
          field('mfa.code', code),
          h('div', { class: 'row end' }, b));
        f.addEventListener('submit', (ev) => {
          ev.preventDefault();
          busy(b, terr, async () => {
            await api('POST', '/api/account/totp/enable', { code: code.value });
            toast(t('account.totp_enabled'));
            render();
          });
        });
        start.remove();
        area.replaceChildren(f);
        code.focus();
      }));
      tinner.append(h('p', { class: 'muted', text: t('account.totp_intro') }), start, area);
    }

    mount(main,
      h('h1', { text: t('account.title') }),
      h('div', { class: 'card' },
        h('div', { class: 'row' },
          h('strong', { text: u.username }),
          h('span', { class: 'badge', text: t(u.role === 'admin' ? 'users.role_admin' : 'users.role_user') }),
          u.email ? h('span', { class: 'muted', text: u.email }) : null,
          u.oidcLinked ? h('span', { class: 'badge ok', text: 'OIDC' }) : null),
        h('p', { class: 'muted small', text: 'Version ' + S.info.version + ' · ' + t(S.info.mode === 'desktop' ? 'account.mode_desktop' : 'account.mode_server') })),
      pform,
      tcard);
  }

  // ------------------------------------------------------------------- boot

  async function boot() {
    const main = document.getElementById('app');
    try {
      await loadLang(pickLang());
      S.info = await api('GET', '/api/info');
      if (!S.info.setupRequired && S.info.mode !== 'desktop') {
        try { setSession(await api('GET', '/api/auth/me')); } catch { /* not logged in */ }
      }
    } catch (e) {
      main.replaceChildren(alertBox('err', 'Start failed: ' + (e.code || e.message)));
      return;
    }
    if (S.info.mode === 'desktop') openLinksInBrowser();
    window.addEventListener('hashchange', render);
    render();
  }

  /**
   * Desktop mode: open external links (target=_blank) in the system's default
   * browser instead of a new WebView window. Uses the runtime Wails injects
   * into the page; without it the WebView's default behaviour stays.
   */
  function openLinksInBrowser() {
    const handle = (ev) => {
      if (ev.type === 'auxclick' && ev.button !== 1) return; // middle click only
      const a = ev.target instanceof Element ? ev.target.closest('a[href]') : null;
      if (!a || (a.target !== '_blank' && ev.type === 'click' && !ev.ctrlKey && !ev.shiftKey && !ev.metaKey)) return;
      let url;
      try { url = new URL(a.href); } catch { return; }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
      if (url.origin === location.origin) return;
      const rt = window.runtime;
      if (!rt || typeof rt.BrowserOpenURL !== 'function') return;
      ev.preventDefault();
      rt.BrowserOpenURL(url.href);
    };
    document.addEventListener('click', handle);
    document.addEventListener('auxclick', handle);
  }

  boot();
})();
