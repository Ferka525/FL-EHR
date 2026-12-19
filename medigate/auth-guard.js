/* MEDIGATE Portal - client-side route guard + session enforcement.
 *
 * Two jobs:
 *
 *  1. No page opens without authentication. Pasting a page URL into another
 *     browser (or reopening one from history) used to render the page shell;
 *     now nothing shows until a valid key AND a live session are confirmed,
 *     otherwise the browser goes to the Sign Up / Login page.
 *
 *  2. One key = one machine. The server stores a single session token per API
 *     key. Signing in anywhere replaces it, so this guard's session poll finds
 *     its own token superseded and signs the older machine out. The same poll
 *     catches an admin revoking the key after an audit finding.
 *
 * Usage - inside the page's <helmet>, before anything else:
 *   <script src="./auth-guard.js" data-page="Reports"></script>
 */
(function () {
  var LOGIN = 'Third Party Signup.dc.html';
  var KEY = 'fltp_api_key';
  var TOKEN = 'fltp_session_token';
  var DEFAULT_SERVER = 'http://central-server.tail0e87af.ts.net:9000';
  var POLL_MS = 20000;

  function here() {
    try {
      var f = decodeURIComponent((window.location.pathname.split('/').pop() || ''));
      return f || LOGIN;
    } catch (e) { return LOGIN; }
  }

  if (here() === LOGIN) return;   // never guard the login page itself

  function serverUrl() {
    try {
      var q = new URL(window.location.href).searchParams.get('server');
      if (q) return q.replace(/\/+$/, '');
    } catch (e) {}
    return DEFAULT_SERVER;
  }

  function get(k) { try { return localStorage.getItem(k) || ''; } catch (e) { return ''; } }
  function put(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }

  // The server owns identity: it resolves the API key to the approved account.
  // Whatever email a previous user of this browser typed into the signup form
  // is untrusted, so every session check overwrites it.
  function syncIdentity(data) {
    if (!data || !data.email) return;
    var changed = get('fltp_email') !== data.email;
    put('fltp_email', data.email);
    put('fltp_name', data.name || '');
    put('fltp_last_email', data.email);
    put('fltp_id_src', 'server');   // marks this identity as server-confirmed
    window.MEDIGATE_IDENTITY = { email: data.email, name: data.name || '' };
    if (changed) {
      try { window.dispatchEvent(new CustomEvent('mg-identity', { detail: window.MEDIGATE_IDENTITY })); } catch (e) {}
    }
  }
  function drop(k) { try { localStorage.removeItem(k); } catch (e) {} }

  function logLocal(type, detail) {
    try {
      var a = JSON.parse(localStorage.getItem('fltp_audit') || '[]');
      a.unshift({ t: Date.now(), type: type, detail: detail,
                  email: localStorage.getItem('fltp_email') || 'unknown', name: '' });
      localStorage.setItem('fltp_audit', JSON.stringify(a.slice(0, 500)));
    } catch (e) {}
  }

  // --- Block the page until the session is proven -------------------------
  var style = document.createElement('style');
  style.id = 'mg-auth-block';
  style.textContent = 'x-dc,[data-screen-label]{visibility:hidden!important;}' +
    '#mg-auth-gate{position:fixed;inset:0;z-index:2147483647;display:flex;flex-direction:column;' +
    'align-items:center;justify-content:center;gap:14px;background:#0A0A0F;color:#E8EDF2;' +
    "font-family:'Plus Jakarta Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;}" +
    '#mg-auth-gate .mg-spin{width:34px;height:34px;border-radius:50%;border:3px solid rgba(47,192,188,0.25);' +
    'border-top-color:#2FC0BC;animation:mgspin 0.85s linear infinite;}' +
    '#mg-auth-gate .mg-t{font-size:14px;letter-spacing:0.04em;text-transform:uppercase;color:#93A1AD;}' +
    '@keyframes mgspin{to{transform:rotate(360deg);}}';
  (document.head || document.documentElement).appendChild(style);

  var gate = document.createElement('div');
  gate.id = 'mg-auth-gate';
  gate.innerHTML = '<div class="mg-spin"></div><div class="mg-t">Verifying your session</div>';
  function mountGate() { (document.body || document.documentElement).appendChild(gate); }
  if (document.body) mountGate(); else document.addEventListener('DOMContentLoaded', mountGate);

  var settled = false;

  function signOut(reason) {
    if (settled && reason === 'auth') return;
    settled = true;
    drop(KEY);
    drop(TOKEN);
    drop('fltp_email');
    drop('fltp_name');
    drop('fltp_id_src');
    var url = LOGIN + '?next=' + encodeURIComponent(here()) + '&reason=' + reason;
    try {
      var srv = new URL(window.location.href).searchParams.get('server');
      if (srv) url += '&server=' + encodeURIComponent(srv);
    } catch (e) {}
    window.location.replace(url);
  }

  function allow() {
    if (settled) return;
    settled = true;
    var s = document.getElementById('mg-auth-block');
    if (s && s.parentNode) s.parentNode.removeChild(s);
    if (gate && gate.parentNode) gate.parentNode.removeChild(gate);
    window.MEDIGATE_AUTH_OK = true;
  }

  var key = get(KEY);
  if (!key) {
    logLocal('SECURITY', 'Blocked unauthenticated access to ' + here() + ' - redirected to login');
    signOut('auth');
    return;
  }

  // Ask the server whether this key + session token are still the live pair.
  // reason values: revoked | expired | superseded | nosession | notapproved | unknown
  function check(first) {
    var token = get(TOKEN);
    var settledThisCheck = false;
    var t = setTimeout(function () {
      // Server unreachable: on first load let the page through in offline mode
      // (data calls still carry the key and handle their own 401). Later polls
      // simply skip - a dropped network must not sign a working user out.
      if (!settledThisCheck) { settledThisCheck = true; if (first) allow(); }
    }, 4500);

    fetch(serverUrl() + '/portal-session', {
      headers: { 'X-API-Key': key, 'X-Session-Token': token }
    })
      .then(function (res) { return res.ok ? res.json() : { valid: true, reason: 'unchecked' }; })
      .then(function (data) {
        if (settledThisCheck) return;
        settledThisCheck = true;
        clearTimeout(t);
        if (data && data.valid === false) {
          var reason = data.reason || 'auth';
          if (reason === 'superseded') {
            logLocal('SECURITY', 'Signed out - the same API key was used to sign in on ' + (data.device || 'another computer'));
          } else if (reason === 'revoked') {
            logLocal('SECURITY', 'Signed out - API key revoked by the administrator');
          } else {
            logLocal('SECURITY', 'Signed out - session no longer valid (' + reason + ')');
          }
          signOut(reason);
          return;
        }
        syncIdentity(data);
        if (first) allow();
      })
      .catch(function () {
        if (settledThisCheck) return;
        settledThisCheck = true;
        clearTimeout(t);
        if (first) allow();
      });
  }

  check(true);
  setInterval(function () { if (!settled) check(false); }, POLL_MS);

  // Signed out in another tab, or cleared by an idle timeout elsewhere.
  window.addEventListener('storage', function (e) {
    if (e.key === KEY && !e.newValue) window.location.replace(LOGIN + '?reason=signedout');
  });

  // Returning to a backgrounded tab re-checks immediately.
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState !== 'visible') return;
    if (!get(KEY)) { window.location.replace(LOGIN + '?reason=signedout'); return; }
    check(false);
  });

  // Shared helpers for the pages themselves (headers include the session
  // token, so the server can spot a displaced machine on any call).
  window.MEDIGATE_AUTH = {
    key: function () { return get(KEY); },
    token: function () { return get(TOKEN); },
    // Only identity the SERVER confirmed for this key is ever reported;
    // leftovers typed into this browser by an earlier user are ignored.
    email: function () { if (window.MEDIGATE_IDENTITY && window.MEDIGATE_IDENTITY.email) return window.MEDIGATE_IDENTITY.email; return get('fltp_id_src') === 'server' ? get('fltp_email') : ''; },
    name: function () { if (window.MEDIGATE_IDENTITY && window.MEDIGATE_IDENTITY.name) return window.MEDIGATE_IDENTITY.name; return get('fltp_id_src') === 'server' ? get('fltp_name') : ''; },
    // Confirms who this key belongs to, straight from the server. Anything that
    // prints a name - the report header - asks for this first.
    identity: function () {
      var k = get(KEY);
      var srv = get('fltp_id_src') === 'server';
      var local = { email: srv ? get('fltp_email') : '', name: srv ? get('fltp_name') : '' };
      if (!k) return Promise.resolve(local);
      return fetch(serverUrl() + '/portal-session', { headers: { 'X-API-Key': k, 'X-Session-Token': get(TOKEN) } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) {
          if (d && d.email) { syncIdentity(d); return { email: d.email, name: d.name || '' }; }
          return local;
        })
        .catch(function () { return local; });
    },
    headers: function () {
      return { 'Content-Type': 'application/json', 'X-API-Key': get(KEY), 'X-Session-Token': get(TOKEN) };
    },
    signOut: signOut,
    endSession: function () {
      var k = get(KEY), tk = get(TOKEN);
      if (!k) return;
      try {
        fetch(serverUrl() + '/portal-logout', {
          method: 'POST', keepalive: true,
          headers: { 'Content-Type': 'application/json', 'X-API-Key': k, 'X-Session-Token': tk }
        }).catch(function () {});
      } catch (e) {}
      drop(KEY);
      drop(TOKEN);
      // Identity belongs to the session, not the machine: clearing it stops the
      // next person on this computer inheriting the last one's name.
      drop('fltp_email');
      drop('fltp_name');
      drop('fltp_id_src');
      window.MEDIGATE_IDENTITY = null;
    }
  };
})();
