// frontend.js
// Browser-based frontend using fetch API to communicate with Express backend

const HARDCODED_PASSWORD = 'MySecretMasterPass123!';
let masterPassword = HARDCODED_PASSWORD;
let dumpData = null;


function $(id) { return document.getElementById(id); }
window.onload = () => {
  $('hardcodedPass').textContent = HARDCODED_PASSWORD;
};

async function unlock() {
  // Always use hardcoded password
  masterPassword = HARDCODED_PASSWORD;
  const res = await fetch('/api/unlock', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: masterPassword })
  });
  const data = await res.json();
  if (data.success) {
    $('auth').style.display = 'none';
    $('manager').style.display = '';
    renderEntries();
  } else {
    alert('Failed to unlock');
  }
}
async function getPassword() {
  const domain = $('domain').value.trim();
  if (!domain) return alert('Enter domain to get password');
  const res = await fetch('/api/get', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain })
  });
  const data = await res.json();
  $('getResult').textContent = data.password !== null ? `Password: ${data.password}` : 'No password found.';
}

async function removePassword() {
  const domain = $('domain').value.trim();
  if (!domain) return alert('Enter domain to remove');
  const res = await fetch('/api/remove', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain })
  });
  const data = await res.json();
  if (data.success) {
    renderEntries();
    alert('Password removed');
  } else {
    alert('No password found for domain');
  }
}

async function addOrUpdate() {
  const domain = $('domain').value.trim();
  const password = $('password').value;
  if (!domain || !password) return alert('Domain and password required');
  const res = await fetch('/api/set', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain, password })
  });
  const data = await res.json();
  if (data.success) {
    $('domain').value = '';
    $('password').value = '';
    renderEntries();
  } else {
    alert('Failed to add/update');
  }
}

async function renderEntries() {
  const entriesDiv = $('entries');
  entriesDiv.innerHTML = '';
  const res = await fetch('/api/list');
  const data = await res.json();
  if (!data.kvs) return;
  for (const tag in data.kvs) {
    const entryDiv = document.createElement('div');
    entryDiv.className = 'entry';
    // Try to get password for this tag
    let password = '(hidden)';
    // Optionally, you can fetch the password if you want to show it
    // But for privacy, you may want to keep it hidden
    entryDiv.innerHTML = `<b>Tag:</b> ${tag}<br><b>Password:</b> ${password}`;
    const actionsDiv = document.createElement('div');
    actionsDiv.className = 'actions';
    const removeBtn = document.createElement('button');
    removeBtn.textContent = 'Remove';
    removeBtn.onclick = async () => {
      await fetch('/api/remove', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: tag })
      });
      renderEntries();
    };
    actionsDiv.appendChild(removeBtn);
    entryDiv.appendChild(actionsDiv);
    entriesDiv.appendChild(entryDiv);
  }
}

$('unlockBtn').onclick = unlock;
$('addBtn').onclick = addOrUpdate;
$('getBtn').onclick = getPassword;
$('removeBtn').onclick = removePassword;
$('dumpBtn').onclick = async () => {
  const res = await fetch('/api/dump', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  });
  const data = await res.json();
  dumpData = data.dump;
  $('dumpArea').style.display = '';
  $('dumpArea').value = JSON.stringify(dumpData);
};
$('restoreBtn').onclick = async () => {
  try {
    const val = $('dumpArea').value;
    if (!val) return alert('Paste dump data first');
    const arr = JSON.parse(val);
    const res = await fetch('/api/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dump: arr })
    });
    const data = await res.json();
    if (data.success) {
      renderEntries();
      alert('Restored!');
    } else {
      alert('Failed to restore: ' + (data.error || 'Unknown error'));
    }
  } catch (e) {
    alert('Failed to restore: ' + e);
  }
};
