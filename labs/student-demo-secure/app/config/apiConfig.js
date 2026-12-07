// [SECURE] All secrets and runtime parameters are loaded from environment variables
module.exports = {
  port: Number(process.env.PORT) || 3000,
  host: process.env.HOST || '127.0.0.1',
  allowedOrigin: process.env.ALLOWED_ORIGIN || 'https://portal.student.edu.vn',
  jwtSecret: process.env.JWT_SECRET || '',
  geminiApiKey: process.env.GEMINI_API_KEY || '',
  databaseUrl: process.env.DATABASE_URL || '',
  tlsOptions: {
    rejectUnauthorized: true
  }
};
