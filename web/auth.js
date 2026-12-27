'use strict';
const statusBox = document.querySelector('#status');
const form = document.querySelector('form');
function show(text, error=false) {
  statusBox.textContent = text;
  statusBox.className = error ? 'error' : '';
}
async function post(path, data) {
  const json = path.endsWith('/finish');
  const r = await fetch('api/' + path, {
    method: 'POST',
    headers: {'X-FgpAuth':'1','Content-Type':json?'application/json':'application/x-www-form-urlencoded'},
    body: json ? JSON.stringify(data) : new URLSearchParams(data)
  });
  if (r.status === 404) throw Error('Login service missing. Check the Tomcat deployment.');
  if (r.status >= 500) throw Error('Service unavailable. Check Tomcat and the database connection.');
  if (r.status === 403) throw Error('Open http://localhost:8080/FgpAuth/ and sign in again.');
  if (r.status === 409) throw Error('This email or passkey is already registered.');
  if (!r.ok) throw Error(path === 'login/start' ? 'No matching passkey. Check your email or use your password.' :
    path.endsWith('/finish') ? 'Verification failed or timed out. Please retry.' : 'Check your details and try again.');
  return r.json();
}
function decode(s) {
  return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0));
}
function encode(buffer) {
  return btoa(Array.from(new Uint8Array(buffer),x=>String.fromCharCode(x)).join(''))
    .replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function passkey(op, fields) {
  if (!window.PublicKeyCredential || !navigator.credentials) throw Error('Passkeys unavailable. Use a supported browser on localhost.');
  const create = op === 'register';
  const {publicKey} = await post(op+'/start',fields);
  publicKey.challenge = decode(publicKey.challenge);
  if (create) publicKey.user.id = decode(publicKey.user.id);
  for (const item of publicKey.allowCredentials || publicKey.excludeCredentials || []) item.id=decode(item.id);
  const c = create ? await navigator.credentials.create({publicKey}) : await navigator.credentials.get({publicKey});
  const response = {};
  for (const key of ['clientDataJSON','attestationObject','authenticatorData','signature','userHandle']) {
    if (c.response[key]) response[key] = encode(c.response[key]);
  }
  await post(op+'/finish',{id:c.id,rawId:encode(c.rawId),type:c.type,response,
    clientExtensionResults:c.getClientExtensionResults() || {}});
}
let busy=false;
async function submit(action) {
  if (busy) return;
  if (action==='login' && !form.elements.email.reportValidity()) return;
  busy=true;
  const buttons=document.querySelectorAll('button');
  buttons.forEach(b=>b.disabled=true);
  show('Please wait…');
  try {
    const fields=Object.fromEntries(new FormData(form));
    if (action==='login') await passkey(action,{email:fields.email});
    else if (action==='register') {
      await passkey(action,fields);
      show('Passkey registered. Sign out to try it.');
      return;
    } else await post(action,action==='logout'?{}:fields);
    location.replace(action==='signup'?'Login.jsp?created=1':action==='logout'?'Login.jsp':'Welcome.jsp');
  } catch(e) {
    show(e.name==='NotAllowedError'?'Request cancelled, timed out or no matching passkey found.':
      e.name==='InvalidStateError'?'This passkey is already registered.':e.message,true);
  } finally {
    form.elements.password.value='';
    buttons.forEach(b=>b.disabled=false);
    busy=false;
  }
}
form.onsubmit=e=>{e.preventDefault();submit(form.dataset.action);};
document.querySelectorAll('button[data-action]').forEach(b=>b.onclick=()=>submit(b.dataset.action));
if(location.search==='?created=1') show('Account created. Sign in to add a passkey.');
window.addEventListener('pageshow',e=>{if(e.persisted) location.reload();});
