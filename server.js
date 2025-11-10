// server.js
// Express server to connect frontend and backend

const express = require('express');
const path = require('path');
const bodyParser = require('body-parser');
const { Keychain } = require('./password-manager');

const app = express();
app.use(bodyParser.json());
app.use(express.static(__dirname));

let keychain = null;
let masterPassword = '';

app.post('/api/unlock', async (req, res) => {
  masterPassword = req.body.password;
  keychain = await Keychain.init(masterPassword);
  res.json({ success: true });
});

app.post('/api/set', async (req, res) => {
  if (!keychain) return res.status(400).json({ error: 'Unlock first' });
  await keychain.set(req.body.domain, req.body.password);
  res.json({ success: true });
});

app.post('/api/get', async (req, res) => {
  if (!keychain) return res.status(400).json({ error: 'Unlock first' });
  const pw = await keychain.get(req.body.domain);
  res.json({ password: pw });
});

app.post('/api/remove', async (req, res) => {
  if (!keychain) return res.status(400).json({ error: 'Unlock first' });
  const result = await keychain.remove(req.body.domain);
  res.json({ success: result });
});

app.get('/api/list', async (req, res) => {
  if (!keychain) return res.status(400).json({ error: 'Unlock first' });
  res.json({ kvs: keychain.data.kvs });
});

app.post('/api/dump', async (req, res) => {
  if (!keychain) return res.status(400).json({ error: 'Unlock first' });
  const dump = await keychain.dump();
  res.json({ dump });
});

app.post('/api/restore', async (req, res) => {
  try {
    const arr = req.body.dump;
    keychain = await Keychain.load(masterPassword, arr[0], arr[1]);
    res.json({ success: true });
  } catch (e) {
    res.status(400).json({ error: e.toString() });
  }
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'frontend.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
