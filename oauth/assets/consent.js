// 同意の画面の動き。設定は config.js（build.mjs が .env から作る）の window.READING_HUB_CONFIG。
import { parseAuthorizationId, describeRedirect, isSafeRedirect, splitScopes, generateNonce } from './logic.js';

const $ = (id) => document.getElementById(id);
const config = window.READING_HUB_CONFIG;

function setStatus(text, isError = false) {
  const el = $('status');
  el.textContent = text;
  el.classList.toggle('error', isError);
}

function show(id) {
  for (const s of ['step-login', 'step-consent']) $(s).hidden = s !== id;
}

async function main() {
  // ほかのサイトの中に埋め込まれていたら、何も出さない（ボタンを押させる罠を防ぐ）
  if (window.top !== window.self) return;
  $('app').hidden = false;

  if (!config || !window.supabase) {
    setStatus('画面の設定が読み込めませんでした。', true);
    return;
  }
  $('mode-banner').hidden = config.mode !== 'staging';

  const authorizationId = parseAuthorizationId(window.location.search);
  if (!authorizationId) {
    setStatus('接続の情報がありません。Claude の画面から接続をやり直してください。', true);
    return;
  }

  // ログインの状態はこの画面を開いている間だけ持つ（ブラウザに保存しない）
  const client = window.supabase.createClient(config.supabaseUrl, config.supabasePublishableKey, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });

  const onSignedIn = () => loadDetails(client, authorizationId);
  show('step-login');
  if (config.mode === 'prod') {
    await setUpGoogle(client, onSignedIn);
  } else {
    setUpPassword(client, onSignedIn);
  }
}

// Google のスクリプトは async で読み込むので、届くまで少し待つ（最大10秒）
async function waitForGoogle(timeoutMs = 10000) {
  const start = Date.now();
  while (!window.google?.accounts?.id) {
    if (Date.now() - start > timeoutMs) return false;
    await new Promise((r) => setTimeout(r, 100));
  }
  return true;
}

async function setUpGoogle(client, onSignedIn) {
  if (!(await waitForGoogle())) {
    setStatus('Google のログインを読み込めませんでした。少し待ってから開き直してください。', true);
    return;
  }
  const nonce = await generateNonce();
  window.google.accounts.id.initialize({
    client_id: config.googleWebClientId,
    nonce: nonce.hashed,
    callback: async (response) => {
      setStatus('ログインしています…');
      const { error } = await client.auth.signInWithIdToken({
        provider: 'google',
        token: response.credential,
        nonce: nonce.raw,
      });
      if (error) {
        setStatus('ログインできませんでした：' + error.message, true);
        return;
      }
      onSignedIn();
    },
  });
  window.google.accounts.id.renderButton($('google-button'), { theme: 'outline', size: 'large', locale: 'ja' });
}

function setUpPassword(client, onSignedIn) {
  const form = $('password-form');
  form.hidden = false;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    setStatus('ログインしています…');
    const { error } = await client.auth.signInWithPassword({
      email: $('email').value,
      password: $('password').value,
    });
    $('password').value = '';
    if (error) {
      setStatus('ログインできませんでした：' + error.message, true);
      return;
    }
    onSignedIn();
  });
}

async function loadDetails(client, authorizationId) {
  setStatus('接続の内容を確かめています…');
  const { data, error } = await client.auth.oauth.getAuthorizationDetails(authorizationId);
  if (error) {
    setStatus('接続の内容を読めませんでした：' + error.message, true);
    return;
  }
  // 前に許可した相手なら、Supabase がそのまま戻り先を返す
  if (!('authorization_id' in data)) {
    await finish(client, data.redirect_url);
    return;
  }

  const redirect = describeRedirect(data.redirect_uri);
  $('client-name').textContent = data.client?.name || '（名前のない相手）';
  $('user-email').textContent = data.user?.email || '';
  $('redirect-host').textContent = redirect.host || data.redirect_uri;
  const kindText = { known: 'Claude', local: 'このパソコンの中', unknown: '見知らぬ相手', invalid: '使えない形' };
  $('redirect-kind').textContent = kindText[redirect.kind];
  $('redirect-kind').dataset.kind = redirect.kind;

  const scopes = $('scopes');
  scopes.replaceChildren(
    ...splitScopes(data.scope).map((s) => {
      const li = document.createElement('li');
      li.textContent = s;
      return li;
    }),
  );

  const approve = $('approve');
  const warning = $('warning');
  const confirmLabel = $('confirm-unknown-label');
  const confirmBox = $('confirm-unknown');
  if (redirect.kind === 'invalid') {
    warning.hidden = false;
    warning.textContent = '戻り先の形が正しくないため、許可できません。';
    approve.disabled = true;
  } else if (redirect.kind === 'unknown') {
    warning.hidden = false;
    warning.textContent =
      '戻り先が Claude（claude.ai / claude.com）ではありません。自分で始めた接続でなければ「許可しない」を押してください。';
    confirmLabel.hidden = false;
    approve.disabled = true;
    confirmBox.addEventListener('change', () => {
      approve.disabled = !confirmBox.checked;
    });
  }

  show('step-consent');
  setStatus('');

  const decide = async (approved) => {
    approve.disabled = true;
    $('deny').disabled = true;
    setStatus(approved ? '許可しています…' : '断っています…');
    const result = approved
      ? await client.auth.oauth.approveAuthorization(authorizationId, { skipBrowserRedirect: true })
      : await client.auth.oauth.denyAuthorization(authorizationId, { skipBrowserRedirect: true });
    if (result.error) {
      setStatus('うまくいきませんでした：' + result.error.message, true);
      return;
    }
    await finish(client, result.data.redirect_url);
  };
  approve.addEventListener('click', () => decide(true), { once: true });
  $('deny').addEventListener('click', () => decide(false), { once: true });
}

async function finish(client, redirectUrl) {
  // この画面のためのログインは、ここで終える（ほかの端末のログインには触れない）
  await client.auth.signOut({ scope: 'local' }).catch(() => {});
  if (!isSafeRedirect(redirectUrl)) {
    setStatus('戻り先の形が正しくないため、移動しません。', true);
    return;
  }
  setStatus('元の画面に戻ります…');
  window.location.assign(redirectUrl);
}

main().catch((e) => setStatus('思わぬ失敗がありました：' + (e?.message ?? e), true));
