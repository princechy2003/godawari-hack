require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const analyzeRoute = require('./routes/analyze');
const { Cache } = require('./cache/cache');

const app = express();
const PORT = process.env.PORT || 3000;

// Trust proxy (for rate limiting behind reverses)
app.set('trust proxy', 1);

// Security headers
app.use(helmet());

// CORS - allow extension origin
app.use(cors({
  // browsers only: this is not authentication
  origin: /^(chrome|moz)-extension:\/\//,
  methods: ['POST', 'GET'],
  allowedHeaders: ['Content-Type']
}));

// Body parsing
app.use(express.json({ limit: '4kb' }));

// Rate limiting
const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' }
});
app.use('/api/', limiter);

// Initialize cache
const cache = new Cache();

// Routes
app.use('/api/analyze', analyzeRoute(cache));

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'trustlens', timestamp: Date.now() });
});

// Error handler
app.use((err, req, res, next) => {
  console.error('Server error:', err.message);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`TRUSTLENS server running on port ${PORT}`);
});
