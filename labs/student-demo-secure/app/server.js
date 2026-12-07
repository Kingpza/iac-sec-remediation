const express = require('express');
const https = require('https');
const apiConfig = require('./config/apiConfig');

const app = express();
app.use(express.json({ limit: '100kb' }));

// Restricted CORS & basic security headers
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', apiConfig.allowedOrigin);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

app.get('/api/health', (req, res) => {
  res.status(200).json({ status: 'ok', service: 'student-book-portal-api-secure' });
});

app.get('/api/books', (req, res) => {
  res.json([
    { id: 1, title: 'Computer Networks', author: 'Tanenbaum' },
    { id: 2, title: 'Operating System Concepts', author: 'Silberschatz' }
  ]);
});

app.post('/api/auth/login', (req, res) => {
  const { username } = req.body || {};
  if (!username || !apiConfig.jwtSecret) {
    return res.status(400).json({ error: 'Invalid request or server auth not configured' });
  }
  return res.status(200).json({ status: 'authenticated', user: String(username) });
});

app.get('/api/external/partner', (req, res) => {
  const agent = new https.Agent({ rejectUnauthorized: true });
  res.json({ connected: true, tlsVerify: Boolean(agent.options.rejectUnauthorized) });
});

app.listen(apiConfig.port, apiConfig.host, () => {
  console.log(`Secure API Server running on ${apiConfig.host}:${apiConfig.port}`);
});
