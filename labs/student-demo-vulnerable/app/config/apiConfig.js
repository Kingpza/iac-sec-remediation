// [VULNERABLE] Hardcoded API keys, database credentials, and insecure TLS settings
module.exports = {
  port: 3000,
  host: "0.0.0.0",
  debug: true,
  jwtSecret: "student_capstone_jwt_secret_2026",
  geminiApiKey: "AIzaSyDummyLeakedKeyForThesisDemo123456",
  paymentGatewaySecret: "pay_demo_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
  githubToken: "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
  databaseUrl: "postgresql://dbadmin:SuperSecretPassword123@db.internal:5432/student_portal",
  tlsOptions: {
    rejectUnauthorized: false
  }
};
