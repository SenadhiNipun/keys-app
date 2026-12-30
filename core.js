// Licence keys with Web Crypto: runs on the iPhone (Safari 17+) and in Node (key maker and tests).
// Makes the same keys as lib/keys.mjs.
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const ROUNDS = 600_000;
export const DAY = 86_400_000;
const { subtle } = globalThis.crypto;
const b64 = (buf) => btoa(Array.from(new Uint8Array(buf), (b) => String.fromCharCode(b)).join(''));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (buf) => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function cleanCode(input) {
  const c = String(input).toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (c.length !== 12 || [...c].some((x) => !ALPHABET.includes(x))) return null;
  return `${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8)}`;
}

async function passwordKey(password, salt, rounds) {
  const base = await subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: rounds }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Locks the private key (PKCS8 bytes) with a password. */
export async function lockKey(pkcs8, password, owner) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await subtle.encrypt({ name: 'AES-GCM', iv }, await passwordKey(password, salt, ROUNDS), pkcs8);
  return { kind: 'rpos-phone-key', v: 1, rounds: ROUNDS, salt: b64(salt), iv: b64(iv), data: b64(data), owner };
}

/** Private key bytes. Throws when the password is wrong. */
export async function openFile(file, password) {
  const key = await passwordKey(password, unb64(file.salt), file.rounds);
  return subtle.decrypt({ name: 'AES-GCM', iv: unb64(file.iv) }, key, unb64(file.data));
}
/** The result can sign, but cannot be read out again. */
export const signingKey = (pkcs8) => subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
export const unlockKey = async (file, password) => signingKey(await openFile(file, password));

// ---------- Face ID ----------
// A passkey gives the same secret every time, but only after Face ID (WebAuthn PRF, iOS 18+).
// That secret locks a second copy of the private key. The password keeps working as well.
const PRF_INPUT = new TextEncoder().encode('restaurant-pos phone key v1');
const prf = { eval: { first: PRF_INPUT } };
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
async function secretKey(secret) {
  const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: PRF_INPUT }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function faceSecret(id) {
  const c = await navigator.credentials.get({ publicKey: { challenge: random(32), allowCredentials: [{ type: 'public-key', id: unb64(id) }], userVerification: 'required', extensions: { prf } } });
  const secret = c.getClientExtensionResults().prf?.results?.first;
  if (!secret) throw new Error('NO_PRF');
  return secret;
}

export async function faceSetup(pkcs8) {
  const c = await navigator.credentials.create({ publicKey: {
    challenge: random(32), rp: { name: 'License Keys' }, user: { id: random(16), name: 'License Keys', displayName: 'License Keys' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' }, extensions: { prf },
  } });
  const result = c.getClientExtensionResults().prf;
  if (!result?.enabled && !result?.results) throw new Error('NO_PRF');
  const id = b64(c.rawId), iv = random(12);
  const secret = result.results?.first ?? await faceSecret(id);
  return { id, iv: b64(iv), data: b64(await subtle.encrypt({ name: 'AES-GCM', iv }, await secretKey(secret), pkcs8)) };
}
export async function faceUnlock(face) {
  return signingKey(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(face.iv) }, await secretKey(await faceSecret(face.id)), unb64(face.data)));
}

export async function makeKey(payload, signer) {
  const body = new TextEncoder().encode(JSON.stringify(payload));
  return `RPOS-${b64url(body)}.${b64url(await subtle.sign({ name: 'Ed25519' }, signer, body))}`;
}
