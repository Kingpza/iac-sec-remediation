const express = require('express');
const https = require('https');
const apiConfig = require('./config/apiConfig');

const app = express();
app.use(express.json());

// Restrict CORS header to trusted origins instead of wildcard
const allowedOrigins = process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : ['http://localhost:3000'];
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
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
  if (username === 'admin' && password === process.env.ADMIN_PASSWORD) {
    return res.json({ token: apiConfig.jwtSecret, role: 'admin' });
  }
  return res.status(401).json({ error: 'Invalid credentials' });
});

app.post('/api/ai/summarize', (req, res) => {
  res.json({
    provider: 'gemini',
    keyPrefix: apiConfig.geminiApiKey.slice(0, 8),
    summary: 'Sample book summary endpoint'
  });
});

app.get('/api/external/partner', (req, res) => {
  const agent = new https.Agent({ rejectUnauthorized: true });
  res.json({ connected: true, tlsVerify: Boolean(agent.options.rejectUnauthorized) });
});

const bindIp = process.env.BIND_IP || '127.0.0.1';
app.listen(apiConfig.port, bindIp, () => {
  console.log(`Secured API Server running on ${bindIp}:${apiConfig.port}`);
});
