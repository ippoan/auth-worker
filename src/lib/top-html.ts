/**
 * Top page HTML template
 * WOFF SDK auth + app navigation menu
 * LINE WORKS アプリ内ブラウザ向けモバイルファースト UI
 */
import { renderAuthCookieScript, AUTH_COOKIE_GLOBAL } from "./auth-cookie-script";
import { DEVELOPER_EMAILS } from "./developer";

export interface AppEntry {
  name: string;
  url: string;
  icon: string;
  description: string;
}

/**
 * StagingFooter-style bar for /top.
 * Mirrors @ippoan/auth-client/StagingFooter.vue but as inline HTML
 * (auth-worker serves plain HTML, no Vue). 表示するのは STAGING の印だけ
 * (Export / Import のボタンは rust-alc-api の staging export / import と一緒に消し、backend の版
 * (rust `/api/health` の読み出し) も W9 で消した。Refs ippoan/rust-alc-api#680)。
 */
export function renderStagingFooter(): string {
  return `<div id="staging-footer" style="position:fixed;bottom:0;left:0;right:0;background:#eab308;color:#713f12;font-size:0.75rem;padding:0.375rem 0.75rem;display:flex;align-items:center;justify-content:space-between;z-index:50;gap:0.5rem;">
    <span style="font-weight:700;">STAGING</span>
  </div>`;
}

export interface TopPageStagingOpts {
  /** Worker env; staging footer is rendered only when this equals "staging". */
  workerEnv?: string;
}

export function renderTopPage(
  apps: AppEntry[],
  authWorkerOrigin: string,
  stagingOpts: TopPageStagingOpts = {},
): string {
  const appsJson = JSON.stringify(apps);
  const footerHtml = stagingOpts.workerEnv === "staging" ? renderStagingFooter() : "";
  return `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
  <title>Logi</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Hiragino Sans', sans-serif;
      background: #f0f2f5;
      min-height: 100dvh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
    }
    .container {
      width: 100%;
      max-width: 400px;
    }
    .header {
      text-align: center;
      margin-bottom: 2rem;
      position: relative;
    }
    .header h1 {
      font-size: 1.5rem;
      color: #1a1a1a;
      font-weight: 700;
    }
    .header p {
      font-size: 0.875rem;
      color: #6b7280;
      margin-top: 0.25rem;
    }

    /* Hamburger menu */
    .hamburger-btn {
      display: none;
      position: absolute;
      top: -4px;
      right: 0;
      width: 44px;
      height: 44px;
      background: none;
      border: none;
      font-size: 1.5rem;
      color: #6b7280;
      cursor: pointer;
      border-radius: 8px;
      -webkit-tap-highlight-color: transparent;
    }
    .hamburger-btn:hover { background: #f3f4f6; }
    .hamburger-btn.visible { display: flex; align-items: center; justify-content: center; }
    .nav-overlay {
      display: none;
      position: fixed;
      inset: 0;
      z-index: 100;
    }
    .nav-overlay.open { display: block; }
    .nav-popover {
      display: none;
      position: fixed;
      width: 220px;
      background: white;
      border: 1px solid #e5e7eb;
      border-radius: 12px;
      box-shadow: 0 4px 24px rgba(0,0,0,0.12);
      z-index: 101;
    }
    .nav-popover::before {
      content: '';
      position: absolute;
      top: 16px;
      left: -6px;
      width: 12px;
      height: 12px;
      background: white;
      border-left: 1px solid #e5e7eb;
      border-bottom: 1px solid #e5e7eb;
      transform: rotate(45deg);
    }
    .nav-popover.open { display: block; }
    .nav-item {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.75rem 1rem;
      text-decoration: none;
      color: #374151;
      font-size: 0.875rem;
      transition: background 0.15s;
      -webkit-tap-highlight-color: transparent;
    }
    .nav-item:first-child { padding-top: 0.875rem; }
    .nav-item:last-child { padding-bottom: 0.875rem; }
    .nav-item:hover { background: #f9fafb; }
    .nav-item-icon {
      width: 28px;
      height: 28px;
      border-radius: 6px;
      background: #f3f4f6;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 0.8rem;
      flex-shrink: 0;
    }

    /* Loading state */
    #loading {
      text-align: center;
      padding: 3rem 1rem;
    }
    #loading .spinner {
      width: 32px; height: 32px;
      border: 3px solid #e5e7eb;
      border-top: 3px solid #3b82f6;
      border-radius: 50%;
      animation: spin 0.8s linear infinite;
      margin: 0 auto 1rem;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    #loading .text {
      font-size: 0.875rem;
      color: #6b7280;
    }

    /* App grid */
    #menu { display: none; }
    #menu.visible { display: block; }
    .app-grid {
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .app-card {
      display: flex;
      align-items: center;
      gap: 1rem;
      background: white;
      border: 1px solid #e5e7eb;
      border-radius: 12px;
      padding: 1.25rem;
      text-decoration: none;
      color: inherit;
      transition: box-shadow 0.15s, transform 0.15s;
      -webkit-tap-highlight-color: transparent;
    }
    .app-card:active {
      transform: scale(0.98);
      box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    }
    .app-icon {
      width: 48px; height: 48px;
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 1.25rem;
      font-weight: 700;
      flex-shrink: 0;
    }
    .app-icon-carins { background: #dbeafe; color: #2563eb; }
    .app-icon-dtako { background: #fef3c7; color: #d97706; }
    .app-icon-items { background: #f0fdf4; color: #16a34a; }
    .app-icon-default { background: #f3f4f6; color: #6b7280; }
    .app-name {
      font-size: 1rem;
      font-weight: 600;
      color: #1a1a1a;
    }
    .app-desc {
      font-size: 0.75rem;
      color: #9ca3af;
      margin-top: 0.125rem;
    }
    .app-arrow {
      margin-left: auto;
      color: #d1d5db;
      font-size: 1.25rem;
    }

    /* Error */
    .error-box {
      background: #fef2f2;
      border: 1px solid #fecaca;
      color: #dc2626;
      padding: 1rem;
      border-radius: 8px;
      font-size: 0.875rem;
      text-align: center;
      margin-bottom: 1rem;
    }
    .error-box a { color: #dc2626; }

    .hidden { display: none !important; }
    .logout-btn {
      display: block;
      margin: 1.5rem auto 0;
      padding: 0.5rem 1rem;
      background: none;
      border: 1px solid #e5e7eb;
      border-radius: 6px;
      color: #9ca3af;
      font-size: 0.75rem;
      cursor: pointer;
      width: auto;
    }
    .logout-btn:hover { background: #f9fafb; color: #6b7280; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>Logi</h1>
      <p class="release-wave-marker">🌊 release wave preview test</p>
      <p id="org-name"></p>
      <button id="hamburger-btn" class="hamburger-btn" onclick="toggleNav(true)">&#9776;</button>
      <div id="nav-popover" class="nav-popover">
        <a href="/admin/users" class="nav-item">
          <div class="nav-item-icon">👤</div>ユーザー管理
        </a>
        <a href="/admin/rich-menu" class="nav-item">
          <div class="nav-item-icon">📋</div>リッチメニュー管理
        </a>
        <a href="/admin/requests" class="nav-item">
          <div class="nav-item-icon">📩</div>アクセスリクエスト
        </a>
        <a href="/admin/sso" class="nav-item">
          <div class="nav-item-icon">🔑</div>SSO設定
        </a>
        <a href="/admin/notify" class="nav-item">
          <div class="nav-item-icon">🔔</div>通知管理
        </a>
        <a href="/admin/line-users" class="nav-item">
          <div class="nav-item-icon">💬</div>LINE ユーザー管理
        </a>
        <a href="/device/setup" class="nav-item">
          <div class="nav-item-icon">🔌</div>デバイス登録 (CoreS3)
        </a>
        <a href="/device/setup/vein" class="nav-item">
          <div class="nav-item-icon">🖐</div>Vein Station のセットアップ
        </a>
        <a href="/device/setup/c6" class="nav-item">
          <div class="nav-item-icon">📟</div>Station C6 のセットアップ
        </a>
        <a href="/maker/certification" class="nav-item hidden" id="nav-maker-certification">
          <div class="nav-item-icon">📄</div>自動点呼機器の認定申請
        </a>
      </div>
    </div>
    <div id="nav-overlay" class="nav-overlay" onclick="toggleNav(false)"></div>

    <!-- Loading (shown during WOFF auth) -->
    <div id="loading">
      <div class="spinner"></div>
      <div class="text">認証中...</div>
    </div>

    <!-- Error -->
    <div id="error" class="error-box hidden"></div>

    <!-- App menu (shown after auth) -->
    <div id="menu">
      <div class="app-grid" id="app-grid"></div>
      <button class="logout-btn" onclick="window.location.replace('/logout')">Logout</button>
    </div>
  </div>

  ${footerHtml}

  <script>
    const AUTH_WORKER = ${JSON.stringify(authWorkerOrigin)};
    const APPS = ${appsJson};
    const AUTH_COOKIE = 'logi_auth_token';
    const AUTH_STORAGE = 'logi_auth';
    const LW_DOMAIN_KEY = 'logi_lw_domain';
    const LW_DOMAIN_COOKIE = 'lw_domain';

    ${renderAuthCookieScript()}

    function getParentDomain() {
      const parts = window.location.hostname.split('.');
      return parts.length > 2 ? '.' + parts.slice(-2).join('.') : window.location.hostname;
    }

    function getCookie(name) {
      const c = document.cookie.split('; ').find(c => c.startsWith(name + '='));
      return c ? c.split('=').slice(1).join('=') : null;
    }

    /**
     * AUTH_COOKIE の候補を全部試し、有効期限内に decode できた最初の値を返す。
     * 無ければ null。cookie 走査 (shadowing 対策、Refs #387/#529) と JWT decode は
     * 共通 snippet (${AUTH_COOKIE_GLOBAL}、auth-cookie-script.ts) に委ねる
     * (ippoan/auth-worker#560)。
     */
    function findValidAuthCookie() {
      return window.${AUTH_COOKIE_GLOBAL}.findValidToken([AUTH_COOKIE], Math.floor(Date.now() / 1000));
    }

    function setCookie(name, value, maxAge) {
      document.cookie = name + '=' + value + '; Domain=' + getParentDomain() + '; Path=/; Max-Age=' + maxAge + '; Secure; SameSite=Lax';
    }

    function clearCookie(name) {
      document.cookie = name + '=; Domain=' + getParentDomain() + '; Path=/; Max-Age=0; Secure; SameSite=Lax';
    }

    function saveLwDomain(domain) {
      localStorage.setItem(LW_DOMAIN_KEY, domain);
      setCookie(LW_DOMAIN_COOKIE, encodeURIComponent(domain), 30 * 24 * 60 * 60);
    }

    function getLwDomain() {
      return localStorage.getItem(LW_DOMAIN_KEY) || null;
    }

    /**
     * JWT payload (2番目のセグメント) を decode する (base64url 対応、Refs #529)。
     * 実体は共通 snippet (${AUTH_COOKIE_GLOBAL}、auth-cookie-script.ts)。
     */
    function decodeJwtPayload(token) {
      return window.${AUTH_COOKIE_GLOBAL}.decodeJwtPayload(token);
    }

    /**
     * Check if JWT exists (sessionStorage → cookie fallback) and is not expired.
     *
     * sessionStorage の値が壊れている/期限切れの場合も cookie にフォールバックする
     * (単に「無い」場合だけでなく)。sessionStorage はタブを閉じるまで残るため、
     * 一度古い/無効な token が書き込まれると、その後どれだけ有効な cookie が
     * 発行されても sessionStorage の古い値を優先し続けてしまい、
     * 「サーバーは 200 を返すのに client だけ毎回 /login に戻る」ループになる
     * (Refs #531 follow-up、2026-09-10 本番実測 — cookie 自体は1個しかなく
     * shadowing ではなかったケース)。有効な cookie が見つかったら
     * sessionStorage も更新して以降の呼び出しを一致させる。
     */
    function getValidToken() {
      var sessionToken = sessionStorage.getItem('auth_token');
      if (sessionToken) {
        var sessionPayload = decodeJwtPayload(sessionToken);
        if (sessionPayload && sessionPayload.exp > Math.floor(Date.now() / 1000)) {
          return { token: sessionToken, orgId: sessionPayload.org, expiresAt: sessionPayload.exp };
        }
      }
      var cookieToken = findValidAuthCookie();
      if (!cookieToken) return null;
      var payload = decodeJwtPayload(cookieToken);
      if (payload && payload.exp > Math.floor(Date.now() / 1000)) {
        sessionStorage.setItem('auth_token', cookieToken);
        return { token: cookieToken, orgId: payload.org, expiresAt: payload.exp };
      }
      return null;
    }

    function showError(msg) {
      document.getElementById('loading').classList.add('hidden');
      const el = document.getElementById('error');
      el.textContent = msg;
      el.classList.remove('hidden');
    }

    function toggleNav(open) {
      var popover = document.getElementById('nav-popover');
      if (open) {
        var btn = document.getElementById('hamburger-btn');
        var r = btn.getBoundingClientRect();
        popover.style.top = r.top + 'px';
        popover.style.left = (r.right + 12) + 'px';
      }
      document.getElementById('nav-overlay').classList.toggle('open', open);
      popover.classList.toggle('open', open);
    }

    /**
     * 開発者アカウントが Google でログインしたときだけ「自動点呼機器の認定申請」を出す。
     * 表示の出し分けだけで、ページと口の認可はサーバ (isDeveloperGoogleSession) が持つ。
     */
    function showDeveloperNav() {
      var developers = ${JSON.stringify(DEVELOPER_EMAILS.map((e) => e.toLowerCase()))};
      var t = getValidToken();
      var p = t && decodeJwtPayload(t.token);
      if (p && !p.token_kind && p.idp === 'google' && developers.indexOf(String(p.email || '').toLowerCase()) >= 0) {
        document.getElementById('nav-maker-certification').classList.remove('hidden');
      }
    }

    function showMenu() {
      document.getElementById('loading').classList.add('hidden');
      showDeveloperNav();
      const menu = document.getElementById('menu');
      menu.classList.add('visible');
      document.getElementById('hamburger-btn').classList.add('visible');

      const grid = document.getElementById('app-grid');
      grid.innerHTML = APPS.map(app => {
        let iconClass = 'app-icon-default';
        if (app.url.includes('carins')) iconClass = 'app-icon-carins';
        if (app.url.includes('ohishi2')) iconClass = 'app-icon-dtako';
        if (app.url.includes('items')) iconClass = 'app-icon-items';
        return '<a href="' + AUTH_WORKER + '/redirect?to=' + encodeURIComponent(app.url) + '" class="app-card">' +
          '<div class="app-icon ' + iconClass + '">' + escapeHtml(app.icon) + '</div>' +
          '<div><div class="app-name">' + escapeHtml(app.name) + '</div>' +
          '<div class="app-desc">' + escapeHtml(app.description) + '</div></div>' +
          '<div class="app-arrow">›</div></a>';
      }).join('');
    }

    function escapeHtml(s) {
      return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    /** WOFF SDK dynamic load */
    function loadWoffSdk() {
      return new Promise(function(resolve, reject) {
        if (typeof woff !== 'undefined') { resolve(); return; }
        var s = document.createElement('script');
        s.src = 'https://static.worksmobile.net/static/wm/woff/edge/3.6/sdk.js';
        s.onload = resolve;
        s.onerror = function() { reject(new Error('WOFF SDK load failed')); };
        document.head.appendChild(s);
      });
    }

    async function init() {
      // 0. Check URL fragment for token (from OAuth callback redirect)
      var hash = window.location.hash;
      if (hash && hash.includes('token=')) {
        var hashParams = new URLSearchParams(hash.slice(1));
        var fragmentToken = hashParams.get('token');
        if (fragmentToken) {
          sessionStorage.setItem('auth_token', fragmentToken);
          // Also save to localStorage for cross-tab persistence
          var payload = decodeJwtPayload(fragmentToken);
          if (payload) {
            localStorage.setItem(AUTH_STORAGE, JSON.stringify({
              token: fragmentToken,
              orgId: payload.tenant_id || payload.org || '',
              expiresAt: payload.exp
            }));
            // Write the shared parent-domain cookie so sibling subdomains can SSO.
            setCookie(AUTH_COOKIE, fragmentToken, 86400);
          }
          // Clean fragment from URL
          history.replaceState(null, '', window.location.pathname + window.location.search);
        }
      }

      // 0b. Hydrate sessionStorage from the parent-domain cookie when missing.
      // sessionStorage is per-tab/per-origin, so a tab that landed here without
      // going through the OAuth callback (e.g. opened directly while another
      // tab on a sibling subdomain was already logged in) starts empty even
      // though the SSO cookie is present. /redirect reads only sessionStorage,
      // so without this hydration clicking an app card would bounce to /login.
      // findValidAuthCookie() (not getCookie()) を使う: 同名 cookie が複数残っている
      // (host-only の古い/無効な cookie が Domain 付きの新しい cookie より先に
      // document.cookie に並ぶ) と、先頭だけ見る getCookie() は無効な方を拾って
      // sessionStorage に書き込んでしまい、以降ずっと未ログイン扱いになる
      // (server 側は getAuthCookies で全候補 verify するので 200 を返すのに、
      // client だけ /login に戻り続けるループになっていた。Refs #529 のフォロー、
      // 2026-09-10 本番実測)。
      if (!sessionStorage.getItem('auth_token')) {
        var cookieToken = findValidAuthCookie();
        if (cookieToken) sessionStorage.setItem('auth_token', cookieToken);
      }

      var params = new URLSearchParams(window.location.search);
      var errorParam = params.get('error');
      if (errorParam === 'no_permission') {
        var el = document.getElementById('error');
        el.textContent = '権限がありません';
        el.classList.remove('hidden');
        history.replaceState(null, '', window.location.pathname);
      }
      var lwParam = params.get('lw');
      var isWoff = params.has('woff');

      // Save lw domain
      if (lwParam) {
        saveLwDomain(lwParam);
      }
      var domain = lwParam || getLwDomain();

      // 1. Already authenticated? Show menu immediately
      var existing = getValidToken();
      if (existing) {
        // Ensure the shared parent-domain cookie (Domain=.ippoan.org) is (re)written
        // on every load when a valid token exists. Without this, a token recovered
        // only from sessionStorage / a host-only cookie never propagates to sibling
        // subdomains (notify/trouble/dtako-logs), so their recoverFromCookie finds
        // nothing and bounces to /login (cross-app re-login bug).
        setCookie(AUTH_COOKIE, existing.token, 86400);
        // Also save to localStorage for consistency
        localStorage.setItem(AUTH_STORAGE, JSON.stringify(existing));
        // Clean URL
        if (lwParam || isWoff) {
          history.replaceState(null, '', window.location.pathname);
        }
        showMenu();
        return;
      }

      // 2. WOFF auth
      if (isWoff && domain) {
        try {
          // Resolve WOFF ID from DB (same origin, no CORS)
          var configRes = await fetch(AUTH_WORKER + '/auth/woff-config?domain=' + encodeURIComponent(domain));
          if (configRes.ok) {
            var configData = await configRes.json();
            await loadWoffSdk();
            await woff.init({ woffId: configData.woffId });
            if (woff.isInClient()) {
              var accessToken = woff.getAccessToken();
              if (accessToken) {
                var authRes = await fetch(AUTH_WORKER + '/auth/woff', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({
                    accessToken: accessToken,
                    domainId: domain,
                    redirectUri: window.location.origin
                  })
                });
                if (authRes.ok) {
                  var data = await authRes.json();
                  var expiresAt = Math.floor(new Date(data.expiresAt).getTime() / 1000);
                  // Store JWT in sessionStorage (primary) + cookie for backward compat
                  sessionStorage.setItem('auth_token', data.token);
                  // Also store in localStorage (for top page reuse)
                  localStorage.setItem(AUTH_STORAGE, JSON.stringify({
                    token: data.token,
                    orgId: data.orgId,
                    expiresAt: expiresAt
                  }));
                  console.log('WOFF: AUTH SUCCESS');
                  history.replaceState(null, '', window.location.pathname);
                  showMenu();
                  return;
                }
              }
            }
          }
        } catch (e) {
          console.warn('WOFF auth failed, falling back to OAuth', e);
        }
      }

      // 3. OAuth fallback
      if (domain) {
        // Redirect to LINE WORKS OAuth directly
        var redirectUri = window.location.origin + '/top';
        window.location.href = AUTH_WORKER + '/oauth/lineworks/redirect?address=' +
          encodeURIComponent(domain) + '&redirect_uri=' + encodeURIComponent(redirectUri);
        return;
      }

      // 4. No domain → login page
      var redirectUri = window.location.origin + '/top';
      window.location.href = AUTH_WORKER + '/login?redirect_uri=' + encodeURIComponent(redirectUri);
    }

    init();
  </script>
</body>
</html>`;
}
