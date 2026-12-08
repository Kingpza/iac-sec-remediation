// [SECURE] Hardcoded secrets removed, using environment variables, and secure TLS settings
module.exports = {
  port: process.env.PORT || 3000,
  host: process.env.HOST || "127.0.0.1",
  debug: process.env.DEBUG === "true" || false,
  jwtSecret: process.env.JWT_SECRET,
  geminiApiKey: process.env.GEMINI_API_KEY,
  paymentGatewaySecret: process.env.PAYMENT_GATEWAY_SECRET,
  githubToken: process.env.GITHUB_TOKEN,
  databaseUrl: process.env.DATABASE_URL,
  tlsOptions: {
    rejectUnauthorized: true
  }
};