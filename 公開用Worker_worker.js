// 学習ProMaster 公開側 Worker（最小版）
// できること：
//   POST /                       AI（Gemini）への中継。ログインした人だけ・1人あたり1日の回数制限つき
//   POST /account/use-google-email  本人のメールを、連携中のGoogleのメールにそろえる
//   POST /admin/delete-user      アカウントの完全削除（本人、または開発者。開発者のアカウントは消せない）
//   GET  /admin/users            ユーザー一覧（開発者だけ）
// それ以外（通報・通知・アクセスログ・日報など）は、まだ入れていません（404を返します）。
//
// 必要な設定（Cloudflareの「変数とシークレット」）
//   FIREBASE_SERVICE_ACCOUNT … 公開側プロジェクトのサービスアカウントの鍵（JSON全体）【シークレット】
//   GEMINI_API_KEY           … Gemini APIキー【シークレット】
//   ALLOWED_ORIGIN           … アプリのURLの「https://studyingpro.github.io」（通常の変数）
//   AI_DAILY_LIMIT           … 1人1日のAI回数（省略すると 10）（通常の変数）
//   GEMINI_MODEL             … 省略すると gemini-3.5-flash-lite（通常の変数）
//   RATE_LIMIT_KV            … KVの紐づけ（変数名は必ずこれ）

const MAX_BODY_BYTES = 6 * 1024 * 1024;   // AIに送る内容の上限（写真つきでも足りる大きさ）

// ---------- 共通 ----------
function corsFor(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = String(env.ALLOWED_ORIGIN || '').split(',').map(s => s.trim()).filter(Boolean);
  const ok = origin && allowed.includes(origin);
  return {
    'Access-Control-Allow-Origin': ok ? origin : (allowed[0] || 'null'),
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}
const respond = (request, env, obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { ...corsFor(request, env), 'Content-Type': 'application/json' } });

// ---------- サービスアカウントで、Googleの操作用トークンを作る ----------
let _sa = null;
const saOf = env => (_sa || (_sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT)));
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64urlStr = s => b64url(new TextEncoder().encode(s));
let _tok = null;
async function adminToken(env) {
  if (_tok && _tok.exp > Date.now() + 60000) return _tok.token;
  const sa = saOf(env);
  const now = Math.floor(Date.now() / 1000);
  const header = b64urlStr(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64urlStr(JSON.stringify({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/cloud-platform', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const pem = String(sa.private_key).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(header + '.' + claim));
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + header + '.' + claim + '.' + b64url(sig),
  });
  const j = await res.json().catch(() => ({}));
  if (!j.access_token) throw new Error('サービスアカウントの認証に失敗しました');
  _tok = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return _tok.token;
}

// ---------- ログインしている人の確認（FirebaseのIDトークンを検証） ----------
let _jwk = { keys: null, exp: 0 };
async function jwks() {
  if (_jwk.keys && Date.now() < _jwk.exp) return _jwk.keys;
  const res = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
  if (!res.ok) throw new Error('jwks');
  _jwk = { keys: (await res.json()).keys || [], exp: Date.now() + 3600 * 1000 };
  return _jwk.keys;
}
function bytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const projectIdOf = env => saOf(env).project_id;
async function verifyToken(env, token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3 || token.length > 4000) throw new Error('bad-token');
  const dec = new TextDecoder();
  const header = JSON.parse(dec.decode(bytes(parts[0])));
  const payload = JSON.parse(dec.decode(bytes(parts[1])));
  if (header.alg !== 'RS256' || !header.kid) throw new Error('bad-alg');
  const jwk = (await jwks()).find(k => k.kid === header.kid);
  if (!jwk) throw new Error('unknown-kid');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, bytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
  if (!ok) throw new Error('bad-signature');
  const now = Math.floor(Date.now() / 1000), project = projectIdOf(env);
  if (payload.aud !== project || payload.iss !== 'https://securetoken.google.com/' + project) throw new Error('bad-claims');
  if (!payload.sub || payload.exp <= now || payload.iat > now + 300) throw new Error('expired');
  return payload;
}
const bearer = request => { const a = request.headers.get('Authorization') || ''; return a.startsWith('Bearer ') ? a.slice(7).trim() : ''; };

// ---------- Firestore（管理者として） ----------
const fsBase = env => 'https://firestore.googleapis.com/v1/projects/' + projectIdOf(env) + '/databases/(default)/documents';
async function fsAuth(env) { return { Authorization: 'Bearer ' + await adminToken(env) }; }
// 見つからない（404）だけを「なし」とみなす。確認できなかったときは例外にして、安全側（消さない）に倒す
async function strictGet(env, path) {
  const r = await fetch(fsBase(env) + '/' + path, { headers: await fsAuth(env) });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('lookup-failed ' + r.status);
  return r.json();
}
async function isDeveloper(env, uid) {
  if (await strictGet(env, 'admins/' + uid)) return true;
  const p = await strictGet(env, 'publicProfiles/' + uid);
  return !!(p && p.fields && p.fields.isOfficial && p.fields.isOfficial.booleanValue);
}

// ---------- 1) AIへの中継 ----------
async function handleAI(request, env, ctx) {
  if (request.method !== 'POST') return respond(request, env, { error: 'method' }, 405);
  if (!env.GEMINI_API_KEY || !env.RATE_LIMIT_KV || !env.FIREBASE_SERVICE_ACCOUNT) return respond(request, env, { error: { message: 'サーバーの設定が終わっていません' } }, 500);
  let uid;
  try { uid = (await verifyToken(env, bearer(request))).sub; }
  catch (e) { return respond(request, env, { error: { message: 'ログインが必要です' } }, 401); }

  const len = Number(request.headers.get('content-length') || 0);
  if (len > MAX_BODY_BYTES) return respond(request, env, { error: { message: '送る内容が大きすぎます' } }, 413);
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return respond(request, env, { error: { message: '送る内容が大きすぎます' } }, 413);
  let body; try { body = JSON.parse(raw); } catch (e) { return respond(request, env, { error: { message: '内容が読み取れません' } }, 400); }
  if (!body || !Array.isArray(body.contents)) return respond(request, env, { error: { message: '内容の形が正しくありません' } }, 400);
  // 余計な機能（ツールの呼び出しなど）は渡さない。必要な項目だけ通す
  const safe = { contents: body.contents };
  if (body.generationConfig && typeof body.generationConfig === 'object') safe.generationConfig = body.generationConfig;
  if (body.systemInstruction && typeof body.systemInstruction === 'object') safe.systemInstruction = body.systemInstruction;
  if (body.safetySettings) safe.safetySettings = body.safetySettings;

  // 1人1日の回数制限（日本時間で日付を切り替える）
  const limit = Math.max(1, parseInt(env.AI_DAILY_LIMIT || '10', 10) || 10);
  const today = new Date(Date.now() + 9 * 3600 * 1000).toISOString().slice(0, 10);
  const kvKey = 'ai:' + uid + ':' + today;
  const count = parseInt((await env.RATE_LIMIT_KV.get(kvKey)) || '0', 10) || 0;
  if (count >= limit) return respond(request, env, { error: { message: '1日の利用上限（' + limit + '回）に達しました。明日またお試しください。' } }, 429);

  const model = env.GEMINI_MODEL || 'gemini-3.5-flash-lite';
  const res = await fetch('https://generativelanguage.googleapis.com/v1beta/models/' + encodeURIComponent(model) + ':generateContent', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': env.GEMINI_API_KEY }, body: JSON.stringify(safe),
  });
  const text = await res.text();
  if (res.ok) await env.RATE_LIMIT_KV.put(kvKey, String(count + 1), { expirationTtl: 60 * 60 * 36 });
  return new Response(text, { status: res.status, headers: { ...corsFor(request, env), 'Content-Type': 'application/json' } });
}

// ---------- 2) 本人のメールを、連携中のGoogleのメールにそろえる ----------
async function handleUseGoogleEmail(request, env) {
  if (request.method !== 'POST') return respond(request, env, { error: 'method' }, 405);
  let uid; try { uid = (await verifyToken(env, bearer(request))).sub; } catch (e) { return respond(request, env, { error: 'unauthorized' }, 401); }
  const H = { ...(await fsAuth(env)), 'Content-Type': 'application/json' };
  const base = 'https://identitytoolkit.googleapis.com/v1/projects/' + projectIdOf(env);
  const lk = await fetch(base + '/accounts:lookup', { method: 'POST', headers: H, body: JSON.stringify({ localId: [uid] }) });
  if (!lk.ok) return respond(request, env, { error: 'lookup-failed' }, 502);
  const u = (((await lk.json()).users) || [])[0];
  if (!u) return respond(request, env, { error: 'not-found' }, 404);
  const infos = u.providerUserInfo || [];
  const g = infos.find(p => p.providerId === 'google.com');
  if (!g || !g.email) return respond(request, env, { error: 'no-google' }, 400);
  if (infos.some(p => p.providerId === 'password')) return respond(request, env, { error: 'password-still-linked' }, 409);
  if (String(u.email || '').toLowerCase() === String(g.email).toLowerCase()) return respond(request, env, { ok: true, unchanged: true });
  const up = await fetch(base + '/accounts:update', { method: 'POST', headers: H, body: JSON.stringify({ localId: uid, email: g.email, emailVerified: true }) });
  if (!up.ok) return respond(request, env, { error: 'update-failed' }, 502);
  return respond(request, env, { ok: true });
}

// ---------- 3) アカウントの完全削除 ----------
async function handleDeleteUser(request, env) {
  if (request.method !== 'POST') return respond(request, env, { error: 'method' }, 405);
  let caller; try { caller = (await verifyToken(env, bearer(request))).sub; } catch (e) { return respond(request, env, { error: 'unauthorized' }, 401); }
  let body = {}; try { body = await request.json(); } catch (e) {}
  const target = String(body.uid || '');
  if (!/^[A-Za-z0-9_-]{6,128}$/.test(target)) return respond(request, env, { error: 'bad-uid' }, 400);

  let callerIsDev = false, targetIsDev = false;
  try {
    targetIsDev = await isDeveloper(env, target);
    callerIsDev = caller === target ? targetIsDev : await isDeveloper(env, caller);
  } catch (e) { return respond(request, env, { error: 'verify-failed' }, 503); }
  if (caller !== target && !callerIsDev) return respond(request, env, { error: 'forbidden' }, 403);
  // 開発者のアカウントは、本人でも他の人でも消せない
  if (targetIsDev) return respond(request, env, { error: 'target-is-official' }, 403);

  const auth = await fsAuth(env), FS = fsBase(env), project = projectIdOf(env);
  const delByName = name => fetch('https://firestore.googleapis.com/v1/' + name, { method: 'DELETE', headers: auth });
  const delDoc = path => fetch(FS + '/' + path, { method: 'DELETE', headers: auth });
  const listNames = async path => { const r = await fetch(FS + '/' + path + '?pageSize=300', { headers: auth }); const j = r.ok ? await r.json() : {}; return (j.documents || []).map(d => d.name); };
  const queryNames = async (col, field, value) => {
    const r = await fetch(FS + ':runQuery', { method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ structuredQuery: { from: [{ collectionId: col }], where: { fieldFilter: { field: { fieldPath: field }, op: 'EQUAL', value: { stringValue: value } } }, limit: 500 } }) });
    const j = r.ok ? await r.json() : [];
    return j.filter(x => x.document).map(x => x.document.name);
  };

  const summary = {};
  try {
    const names = [];
    names.push(...await listNames('users/' + target + '/appData'));
    names.push(...await listNames('users/' + target + '/privateFeedPosts'));
    names.push(...await queryNames('survey_responses', 'uid', target));
    names.push(...await queryNames('feedback', 'uid', target));
    for (const n of names) await delByName(n);
    summary.related = names.length;
    for (const p of ['users', 'publicProfiles', 'leaderboard', 'supporters']) await delDoc(p + '/' + target);
    summary.firestore = true;
  } catch (e) { summary.firestore = false; summary.firestoreError = String(e && e.message || e); }

  const ad = await fetch('https://identitytoolkit.googleapis.com/v1/projects/' + project + '/accounts:delete', {
    method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' }, body: JSON.stringify({ localId: target }),
  });
  if (!ad.ok) {
    const msg = await ad.text();
    if (!/USER_NOT_FOUND/i.test(msg)) return respond(request, env, { error: 'auth-delete-failed', summary }, 502);
  }
  summary.auth = true;
  return respond(request, env, { ok: true, summary });
}

// ---------- 4) ユーザー一覧（開発者だけ） ----------
async function handleAdminUsers(request, env) {
  if (request.method !== 'GET') return respond(request, env, { error: 'method' }, 405);
  let caller; try { caller = (await verifyToken(env, bearer(request))).sub; } catch (e) { return respond(request, env, { error: 'unauthorized' }, 401); }
  try { if (!(await isDeveloper(env, caller))) return respond(request, env, { error: 'forbidden' }, 403); }
  catch (e) { return respond(request, env, { error: 'verify-failed' }, 503); }
  const auth = await fsAuth(env), project = projectIdOf(env);
  const users = {}; let token = '';
  for (let i = 0; i < 10; i++) {
    const r = await fetch('https://identitytoolkit.googleapis.com/v1/projects/' + project + '/accounts:batchGet?maxResults=500' + (token ? '&nextPageToken=' + encodeURIComponent(token) : ''), { headers: auth });
    if (!r.ok) return respond(request, env, { error: 'lookup-failed', status: r.status }, 502);
    const j = await r.json();
    for (const u of (j.users || [])) {
      users[u.localId] = {
        email: u.email || '',
        provider: (u.providerUserInfo && u.providerUserInfo[0] && u.providerUserInfo[0].providerId) || (u.email ? 'password' : 'anonymous'),
        createdMs: Number(u.createdAt) || 0, loginMs: Number(u.lastLoginAt) || 0,
      };
    }
    token = j.nextPageToken || ''; if (!token) break;
  }
  return respond(request, env, { users });
}

// ---------- アイコンの引き継ぎ（券とひきかえに、前のサイトの画像を1回だけ受け取る） ----------
//   OLD_API_BASE … 前のサイトのWorkerのURL（通常の変数。ここ以外には書かない）
async function handlePhotoTake(request, env) {
  if (request.method !== 'POST') return respond(request, env, { error: 'method' }, 405);
  try { await verifyToken(env, bearer(request)); } catch (e) { return respond(request, env, { error: 'auth' }, 401); }
  if (!/^https:\/\/[^\s"'<>]+$/.test(String(env.OLD_API_BASE || ''))) return respond(request, env, { error: 'not-ready' }, 500);
  let body; try { body = await request.json(); } catch (e) { return respond(request, env, { error: 'json' }, 400); }
  const ticket = String((body && body.ticket) || '');
  if (!/^[0-9a-f]{64}$/.test(ticket)) return respond(request, env, { error: 'ticket' }, 400);
  const res = await fetch(String(env.OLD_API_BASE).replace(/\/+$/, '') + '/handoff/photo-take', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ticket }) });
  if (!res.ok) return respond(request, env, { error: 'expired' }, 404);
  const j = await res.json().catch(() => null);
  const photo = j && j.photo;
  if (typeof photo !== 'string' || photo.length > 400000 || !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+\/=]+$/.test(photo)) return respond(request, env, { error: 'bad-photo' }, 422);
  return respond(request, env, { photo });
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsFor(request, env) });
    const path = new URL(request.url).pathname.replace(/\/+$/, '') || '/';
    try {
      if (path === '/') return await handleAI(request, env, ctx);
      if (path === '/account/use-google-email') return await handleUseGoogleEmail(request, env);
      if (path === '/admin/delete-user') return await handleDeleteUser(request, env);
      if (path === '/admin/users') return await handleAdminUsers(request, env);
      if (path === '/photo/take') return await handlePhotoTake(request, env);
    } catch (e) {
      console.error('worker error', e && e.message);
      return respond(request, env, { error: 'server-error' }, 500);
    }
    return respond(request, env, { error: 'not-found' }, 404);
  },
};
