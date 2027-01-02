import { cleanCode, DAY, faceSetup, faceUnlock, makeKey, openFile, signingKey } from './core.js';

const $ = (s) => document.querySelector(s);
const read = (k, empty) => { try { return JSON.parse(localStorage.getItem(k)) ?? empty; } catch { return empty; } };
const write = (k, v) => localStorage.setItem(k, JSON.stringify(v));
const date = (ms) => (ms ? new Date(ms).toLocaleDateString('en-GB') : 'හැමදාටම');
let signing = null;
let raw = null; // private key bytes, kept only until Face ID is set up or the page locks

function screen() {
  const file = read('key', null);
  $('#setup').hidden = !!file;
  $('#unlock').hidden = !file || !!signing;
  $('#main').hidden = !signing;
  const face = read('face', null);
  $('#face').hidden = !face;
  $('#face-setup').hidden = !raw || !!face || !window.PublicKeyCredential;
  if (signing) list();
}
function lock() { signing = null; raw = null; $('#result').hidden = true; screen(); }

$('#file').onchange = async (e) => {
  const err = $('#setup .error'); err.textContent = '';
  try {
    const f = JSON.parse(await e.target.files[0].text());
    if (f.kind !== 'rpos-phone-key' || f.v !== 1 || !f.owner?.name) throw new Error();
    write('key', f);
    localStorage.removeItem('face');
    void navigator.storage?.persist?.();
    screen();
  } catch { err.textContent = 'මේ file එක වැරදියි. phone-key.json එක තෝරන්න.'; }
  e.target.value = '';
};

$('#unlock').onsubmit = async (e) => {
  e.preventDefault();
  const err = $('#unlock .error'), btn = $('#unlock button'), pw = $('#password');
  err.textContent = ''; btn.disabled = true;
  try { raw = await openFile(read('key', null), pw.value); signing = await signingKey(raw); pw.value = ''; screen(); }
  catch (x) { err.textContent = x.name === 'NotSupportedError' ? 'iPhone එකේ iOS update කරන්න (iOS 17 හෝ අලුත්).' : 'Password එක වැරදියි.'; }
  btn.disabled = false;
};

$('#face').onclick = async () => {
  const err = $('#unlock .error'); err.textContent = '';
  try { signing = await faceUnlock(read('face', null)); screen(); }
  catch { err.textContent = 'Face ID වැඩ කළේ නෑ. ආපහු උත්සාහ කරන්න, නැත්නම් password එක ගහන්න.'; }
};
$('#face-on').onclick = async () => {
  const err = $('#face-setup .error'); err.textContent = '';
  try { write('face', await faceSetup(raw)); raw = null; screen(); }
  catch (x) { err.textContent = x.message === 'NO_PRF' ? 'මේ phone එකේ Face ID මේකට වැඩ කරන්නේ නෑ. iOS 18 හෝ අලුත් එකක් ඕන.' : 'Face ID දාන්න බැරි වුණා. ආපහු උත්සාහ කරන්න.'; }
};

const form = $('#make');
// a name used before fills in its phone number
form.who.oninput = () => { const old = read('issued', []).find((k) => k.name === form.who.value.trim()); if (old?.phone) form.phone.value = old.phone; };
form.type.onchange = () => { $('#days-box').hidden = form.type.value === 'TEST'; const ty = form.type.value; form.days.value = { MONTHLY: '30', FULL: '' }[ty] ?? '14'; form.phone.required = ty === 'MONTHLY' || ty === 'FULL'; $('#hint').textContent = { FULL: 'හිස්ව තිබ්බොත් හැමදාටම.', MONTHLY: 'පළවෙනි මාසේ. ඊට පස්සේ admin page එකෙන් "ගෙව්වා" ඔබන්න.' }[ty] ?? ''; };
form.onsubmit = async (e) => {
  e.preventDefault();
  const err = form.querySelector('.error'); err.textContent = '';
  const machine = cleanCode(form.machine.value), who = form.who.value.trim(), days = form.days.value === '' ? null : Number(form.days.value), test = form.type.value === 'TEST', monthly = form.type.value === 'MONTHLY', phone = form.phone.value.trim(), type = test ? 'DEMO' : monthly ? 'FULL' : form.type.value;
  if (!machine) return void (err.textContent = 'Computer code එක වැරදියි. අකුරු සහ ඉලක්කම් 12ක් තියෙන්න ඕන.');
  if (!who) return void (err.textContent = 'කාටද කියලා දාන්න.');
  if (type === 'FULL' && !phone) return void (err.textContent = 'Restaurant එකේ phone number එක දාන්න.');
  if (days === null ? type === 'DEMO' || monthly : !Number.isInteger(days) || days < 1 || days > 3650) return void (err.textContent = 'දවස් ගණන 1 – 3650 අතර දාන්න.');
  const { owner } = read('key', null), issued = Date.now();
  const id = [...crypto.getRandomValues(new Uint8Array(4))].map((b) => b.toString(16).padStart(2, '0')).join('');
  const payload = { id, type, ...(monthly ? { plan: 'MONTHLY' } : {}), machine, name: who.slice(0, 80), phone, issued, expires: test ? issued + 5 * 60_000 : days ? issued + days * DAY : null, owner: owner.name, ownerPhone: owner.phone };
  try {
    const entry = { ...payload, key: await makeKey(payload, signing) };
    write('issued', [entry, ...read('issued', [])]);
    show(entry); list();
  } catch (x) { err.textContent = x.message; }
};

function show(k) {
  $('#result').hidden = false;
  $('#for').textContent = `${k.name} – ${k.plan ?? k.type} – ${k.machine}`;
  $('#key').value = k.key;
  $('#wa').href = `https://wa.me/${k.phone.replace(/\D/g, '').replace(/^0/, '94')}?text=${encodeURIComponent(`Restaurant POS license key (${k.name}):\n\n${k.key}`)}`;
  $('#result').scrollIntoView({ behavior: 'smooth', block: 'center' });
}
function list() {
  $('#names').replaceChildren(...[...new Set(read('issued', []).map((k) => k.name))].map((n) => new Option(n, n)));
  $('#list').replaceChildren(...read('issued', []).map((k) => {
    const li = document.createElement('li'), b = document.createElement('button'), s = document.createElement('small');
    b.type = 'button'; b.textContent = k.name; b.onclick = () => show(k);
    s.textContent = `${k.plan ?? k.type} · ${k.machine} · ${date(k.issued)} → ${date(k.expires)}`;
    li.append(b, s); return li;
  }));
}
$('#copy').onclick = async () => { await navigator.clipboard.writeText($('#key').value); $('#copy').textContent = 'Copied ✓'; setTimeout(() => { $('#copy').textContent = 'Copy'; }, 1500); };
$('#lock').onclick = lock;
$('#remove').onclick = () => { if (confirm('මේ phone එකෙන් key file එක අයින් කරන්නද?')) { localStorage.removeItem('key'); localStorage.removeItem('face'); lock(); } };

// lock again after 5 minutes away (long enough to copy a code from WhatsApp)
let left = 0;
document.addEventListener('visibilitychange', () => { if (document.hidden) left = Date.now(); else if (left && Date.now() - left > 5 * 60_000) lock(); });
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => undefined);
screen();
