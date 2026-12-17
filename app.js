/* PGP Encrypt / Decrypt — all logic runs locally in the browser. */

// ---------- UI helpers ----------
function showTab(name) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(b => {
    b.classList.remove('active');
    b.setAttribute('aria-selected', 'false');
  });
  var cap = name.charAt(0).toUpperCase() + name.slice(1);
  document.getElementById('panel' + cap).classList.add('active');
  var tab = document.getElementById('tab' + cap);
  tab.classList.add('active');
  tab.setAttribute('aria-selected', 'true');
}

function setStatus(id, msg, kind) {
  var el = document.getElementById(id);
  el.textContent = msg || '';
  el.className = 'status' + (kind ? ' ' + kind : '');
}

function downloadBlob(blob, filename) {
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// Show chosen filename in the custom file-drop label
function wireFileInputs() {
  document.querySelectorAll('.file-input').forEach(function (input) {
    input.addEventListener('change', function () {
      var drop = input.closest('.field').querySelector('.file-drop');
      var text = drop.querySelector('.file-drop-text');
      if (input.files && input.files[0]) {
        text.textContent = input.files[0].name;
        drop.classList.add('has-file');
      } else {
        text.textContent = 'Choose file';
        drop.classList.remove('has-file');
      }
    });
  });
}

// ---------- Key loading ----------
async function readKeyFile(file) {
  var bytes = new Uint8Array(await file.arrayBuffer());
  var head = new TextDecoder().decode(bytes.slice(0, 20));
  if (head.indexOf('-----BEGIN') !== -1) {
    return await openpgp.readKey({ armoredKey: new TextDecoder().decode(bytes) });
  }
  return await openpgp.readKey({ binaryKey: bytes });
}

async function readPrivateKeyFile(file) {
  var bytes = new Uint8Array(await file.arrayBuffer());
  var head = new TextDecoder().decode(bytes.slice(0, 20));
  if (head.indexOf('-----BEGIN') !== -1) {
    return await openpgp.readPrivateKey({ armoredKey: new TextDecoder().decode(bytes) });
  }
  return await openpgp.readPrivateKey({ binaryKey: bytes });
}

// ---------- Encrypt ----------
async function doEncrypt() {
  var statusId = 'encStatus';
  try {
    var keyFile = document.getElementById('pubKeyFile').files[0];
    var file = document.getElementById('encFile').files[0];
    if (!keyFile) return setStatus(statusId, 'Please choose a public key file.', 'error');
    if (!file) return setStatus(statusId, 'Please choose a file to encrypt.', 'error');

    setStatus(statusId, 'Encrypting…', 'busy');
    var publicKey = await readKeyFile(keyFile);
    var message = await openpgp.createMessage({
      binary: new Uint8Array(await file.arrayBuffer())
    });
    var encrypted = await openpgp.encrypt({
      message: message,
      encryptionKeys: publicKey,
      format: 'armored'
    });

    downloadBlob(new Blob([encrypted], { type: 'text/plain' }),
                 'enc-' + file.name + '.asc');
    setStatus(statusId, 'Done! Downloaded enc-' + file.name + '.asc', 'ok');
  } catch (err) {
    setStatus(statusId, 'Error: ' + (err && err.message ? err.message : err), 'error');
  }
}

// ---------- Decrypt ----------
async function doDecrypt() {
  var statusId = 'decStatus';
  try {
    var keyFile = document.getElementById('privKeyFile').files[0];
    var pass = document.getElementById('passphrase').value;
    var file = document.getElementById('decFile').files[0];
    if (!keyFile) return setStatus(statusId, 'Please choose a private key file.', 'error');
    if (!file) return setStatus(statusId, 'Please choose a file to decrypt.', 'error');

    setStatus(statusId, 'Decrypting…', 'busy');
    var privateKey = await readPrivateKeyFile(keyFile);

    // Unlock passphrase-protected key
    if (typeof privateKey.isDecrypted === 'function' && !privateKey.isDecrypted()) {
      if (!pass) return setStatus(statusId, 'This key needs a passphrase.', 'error');
      privateKey = await openpgp.decryptKey({ privateKey: privateKey, passphrase: pass });
    }

    // Detect armored vs binary message
    var bytes = new Uint8Array(await file.arrayBuffer());
    var head = new TextDecoder().decode(bytes.slice(0, 20));
    var message;
    if (head.indexOf('-----BEGIN') !== -1) {
      message = await openpgp.readMessage({ armoredMessage: new TextDecoder().decode(bytes) });
    } else {
      message = await openpgp.readMessage({ binaryMessage: bytes });
    }

    var decrypted = await openpgp.decrypt({
      message: message,
      decryptionKeys: privateKey,
      format: 'binary'
    });

    var name = 'dec-' + file.name;
    downloadBlob(new Blob([decrypted.data], { type: 'application/octet-stream' }), name);
    setStatus(statusId, 'Done! Downloaded ' + name, 'ok');
  } catch (err) {
    setStatus(statusId, 'Error: ' + (err && err.message ? err.message : err), 'error');
  }
}

// ---------- Init ----------
document.addEventListener('DOMContentLoaded', wireFileInputs);
window.showTab = showTab;
window.doEncrypt = doEncrypt;
window.doDecrypt = doDecrypt;
