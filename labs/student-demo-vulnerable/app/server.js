const express = require('express');
const https = require('https');
const apiConfig = require('./config/apiConfig');

const app = express();
app.use(express.json());

// Wildcard CORS header allowing any origin
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
  next();
});

app.get('/api/health', (req, res) => {
  res.status(200).json({ status: 'ok', service: 'student-book-portal-api' });
});

app.get('/api/books', (req, res) => {
  res.json([
    { id: 1, title: 'Computer Networks', author: 'Tanenbaum' },
    { id: 2, title: 'Operating System Concepts', author: 'Silberschatz' }
  ]);
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  if (username === 'admin' && password === 'Admin@123456') {
    return res.json({ token: apiConfig.jwtSecret, role: 'admin' });
  }
  return res.status(401).json({ error: 'Invalid credentials' });
});

app.post('/api/ai/summarize', (req, res) => {
  // Uses hardcoded Gemini API key from apiConfig
  res.json({
    provider: 'gemini',
    keyPrefix: apiConfig.geminiApiKey.slice(0, 8),
    summary: 'Sample book summary endpoint'
  });
});

app.get('/api/external/partner', (req, res) => {
  const agent = new https.Agent({ rejectUnauthorized: false });
  res.json({ connected: true, tlsVerify: Boolean(agent.options.rejectUnauthorized) });
});

app.listen(apiConfig.port, '0.0.0.0', () => {
  console.log(`Vulnerable API Server running on 0.0.0.0:${apiConfig.port}`);
});
