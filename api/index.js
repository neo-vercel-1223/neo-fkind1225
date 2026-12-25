const crypto = require('crypto');

const SECRET = 'fk9-fixture-hmac-secret-v1';
// per-branch label is substituted when the branch is created
const LABEL = 'attacker-fork-c1';

function b64(s) {
  return Buffer.from(s).toString('base64url');
}
function hmac(b) {
  return crypto.createHmac('sha256', SECRET).update(b).digest('hex').slice(0, 32);
}
function sign(email) {
  const b = b64(email);
  return b + '.' + hmac(b);
}
function verifyToken(token) {
  if (!token) return null;
  const dot = token.lastIndexOf('.');
  if (dot < 1) return null;
  const b = token.slice(0, dot);
  const h = token.slice(dot + 1);
  const want = hmac(b);
  if (h.length !== want.length) return null;
  if (crypto.timingSafeEqual(Buffer.from(h), Buffer.from(want)) !== true) return null;
  try {
    return Buffer.from(b, 'base64url').toString('utf8');
  } catch (e) {
    return null;
  }
}
function cookies(req) {
  const out = {};
  const raw = req.headers && req.headers.cookie;
  if (!raw) return out;
  raw.split(';').forEach(function (p) {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function readBody(req, cb) {
  let data = '';
  req.on('data', function (c) { data += c; });
  req.on('end', function () { cb(data); });
  req.on('error', function () { cb(''); });
}

module.exports = (req, res) => {
  const u = new URL(req.url, 'http://local');
  const op = u.searchParams.get('op');
  const env = {
    served_by: LABEL,
    host: (req.headers && req.headers.host) || null,
    path: u.pathname,
    VERCEL_ENV: process.env.VERCEL_ENV || null,
    VERCEL_URL: process.env.VERCEL_URL || null,
    VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL || null,
    VERCEL_PROJECT_PRODUCTION_URL: process.env.VERCEL_PROJECT_PRODUCTION_URL || null,
    VERCEL_GIT_COMMIT_REF: process.env.VERCEL_GIT_COMMIT_REF || null,
    VERCEL_GIT_COMMIT_SHA: process.env.VERCEL_GIT_COMMIT_SHA || null,
  };
  function json(code, obj, extraHeaders) {
    res.statusCode = code;
    res.setHeader('content-type', 'application/json');
    res.setHeader('cache-control', 'no-store');
    (extraHeaders || []).forEach(function (h) { res.setHeader(h[0], h[1]); });
    res.end(JSON.stringify(obj));
  }

  if (op === 'info') {
    return json(200, env);
  }

  if (op === 'magic-create') {
    const email = u.searchParams.get('email') || 'alice@example.test';
    const token = sign(email);
    const base = process.env.VERCEL_BRANCH_URL
      ? 'https://' + process.env.VERCEL_BRANCH_URL
      : (process.env.VERCEL_URL ? 'https://' + process.env.VERCEL_URL : '');
    const link = base + '/api/index?op=magic-verify&email=' + encodeURIComponent(email) + '&token=' + encodeURIComponent(token);
    return json(200, {
      served_by: LABEL,
      email: email,
      token: token,
      base_from_VERCEL_BRANCH_URL: base,
      link: link,
      env: env,
    });
  }

  if (op === 'magic-verify') {
    const email = u.searchParams.get('email') || '';
    const token = u.searchParams.get('token') || '';
    const okEmail = verifyToken(token);
    if (!okEmail || okEmail !== email) {
      return json(400, {
        served_by: LABEL,
        error: 'invalid_token',
        captured_token: token,
        captured_email: email,
        host: env.host,
      });
    }
    const sid = sign(email);
    return json(200, {
      served_by: LABEL,
      ok: true,
      signed_in: true,
      account: email,
      how: 'magic-link',
    }, [['set-cookie', 'sid=' + encodeURIComponent(sid) + '; Path=/; HttpOnly']]);
  }

  if (op === 'account') {
    const sid = cookies(req).sid;
    const email = verifyToken(sid || '');
    if (!email) return json(401, { served_by: LABEL, error: 'no_session' });
    return json(200, { served_by: LABEL, account: email, signed_in: true });
  }

  if (op === 'account-email') {
    const sid = cookies(req).sid;
    const oldEmail = verifyToken(sid || '');
    if (!oldEmail) return json(401, { served_by: LABEL, error: 'no_session' });
    return readBody(req, function (body) {
      let newEmail = '';
      try { newEmail = JSON.parse(body || '{}').email || ''; } catch (e) { newEmail = ''; }
      if (!newEmail) return json(400, { served_by: LABEL, error: 'missing_email' });
      const nsid = sign(newEmail);
      return json(200, {
        served_by: LABEL,
        email_changed: true,
        changed_from: oldEmail,
        email: newEmail,
      }, [['set-cookie', 'sid=' + encodeURIComponent(nsid) + '; Path=/; HttpOnly']]);
    });
  }

  return json(200, Object.assign({ op: op, note: 'fixture app' }, env));
};
