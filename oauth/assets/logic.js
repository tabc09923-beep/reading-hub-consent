// 同意の画面で使う、画面に関係しない小さな処理。
// ブラウザ（consent.js から読み込む）と Node のテストの両方で動く。

// 接続先として見慣れている相手。これ以外は画面で強く注意を出す。
// - claude.ai / claude.com：Claude のコネクタの戻り先
// - localhost / 127.0.0.1：Claude Code や試験用のツール（パソコンの中）
const KNOWN_HOSTS = ['claude.ai', 'claude.com'];
const LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

/** URL の ?authorization_id= を取り出す。形がおかしければ null。 */
export function parseAuthorizationId(search) {
  const id = new URLSearchParams(search).get('authorization_id');
  if (!id) return null;
  // Supabase が付ける ID は英数字と - _ だけ。余計な文字が入ったものは使わない
  if (!/^[A-Za-z0-9_-]{1,200}$/.test(id)) return null;
  return id;
}

/**
 * 戻り先（redirect_uri）を、画面に出す形にする。
 * kind: 'known'（Claude）, 'local'（パソコンの中）, 'unknown'（見知らぬ相手）, 'invalid'
 */
export function describeRedirect(redirectUri) {
  let url;
  try {
    url = new URL(redirectUri);
  } catch {
    return { kind: 'invalid', host: '', origin: '' };
  }
  const host = url.hostname.toLowerCase();
  if (LOCAL_HOSTS.includes(host) && (url.protocol === 'http:' || url.protocol === 'https:')) {
    return { kind: 'local', host: url.host, origin: url.origin };
  }
  if (url.protocol !== 'https:') {
    return { kind: 'invalid', host: url.host, origin: url.origin };
  }
  const known = KNOWN_HOSTS.some((h) => host === h || host.endsWith('.' + h));
  return { kind: known ? 'known' : 'unknown', host: url.host, origin: url.origin };
}

/** 承認・拒否のあとに移動してよい URL か。http(s) 以外（javascript: など）は移動しない。 */
export function isSafeRedirect(url) {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && LOCAL_HOSTS.includes(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

/** 空白区切りの scope を配列にする。 */
export function splitScopes(scope) {
  return String(scope ?? '')
    .split(/\s+/)
    .filter((s) => s.length > 0);
}

/**
 * Google ログイン用の nonce を作る。
 * raw は Supabase の signInWithIdToken に、hashed（SHA-256 の16進）は Google に渡す。
 */
export async function generateNonce(cryptoImpl = globalThis.crypto) {
  const bytes = cryptoImpl.getRandomValues(new Uint8Array(32));
  const raw = btoa(String.fromCharCode(...bytes));
  const digest = await cryptoImpl.subtle.digest('SHA-256', new TextEncoder().encode(raw));
  const hashed = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return { raw, hashed };
}
