// Signs a client assertion (private_key_jwt, RFC 7523) with the ES256 key of
// the Service Client named by `signer`. Needs Web Crypto, which the Postman
// app and CLI have and Newman does not.
const alive = setInterval(() => {}, 100); // the request waits for this script
(async () => {
  try {
    const signer = pm.variables.get('signer');
    const id = pm.variables.get(`${signer}_client_id`);
    const jwk = JSON.parse(pm.variables.get(`${signer}_key`));
    const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const part = (value) => base64url(new TextEncoder().encode(JSON.stringify(value)));
    const now = Math.floor(Date.now() / 1000);
    const input = `${part({ alg: 'ES256', typ: 'JWT', kid: jwk.kid })}.${part({
      iss: id, sub: id, aud: `${pm.variables.get('baseUrl')}/oauth/token`, jti: require('uuid').v4(), iat: now, exp: now + 60,
    })}`;
    const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
    const { kty, crv, x, y, d } = jwk;
    const key = await crypto.subtle.importKey('jwk', { kty, crv, x, y, d }, algorithm, false, ['sign']);
    const signature = await crypto.subtle.sign(algorithm, key, new TextEncoder().encode(input));
    pm.variables.set('client_assertion', `${input}.${base64url(new Uint8Array(signature))}`);
  } finally {
    clearInterval(alive);
  }
})();
