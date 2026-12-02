
//require('dotenv').config();
const path = require('path');
const fs = require('fs');
const dotenv = require('dotenv');

const envPath = path.join(__dirname, '.env');

console.log('Looking for .env at:', envPath);
console.log('.env exists:', fs.existsSync(envPath));

const result = dotenv.config({ path: envPath });

const express = require('express');
const cors = require('cors');

//----------------
console.log('ENV FILE:', path.join(__dirname, '.env'));
console.log('JWT SECRET LOADED:', !!process.env.JWT_SECRET);
//-----------------


const adminRoutes = require('./routes/admin');
const attendanceRoutes = require('./routes/attendance');
const teacherRoutes = require('./routes/teacher');

const app = express();

// Middlewares
app.use(cors({
  origin: '*', // Adjust this to your frontend's URL
}));
app.use(express.json());

// Health route
app.get('/api/health', (req, res) => {
  res.json({ status: 'running', timestamp: new Date().toISOString() });
});

// Mount Routes
app.use('/api/admin', adminRoutes);
app.use('/api/attendance', attendanceRoutes);
app.use('/api/teacher', teacherRoutes);

const PORT = process.env.PORT || 5000;

// Backend Health/status route
app.get('/', (req, res) => {
  res.json({
    status: 'running',
    timestamp: new Date().toISOString()
  });
});

// Start the server only when executed directly (not when imported by Vercel serverless handler)
if (require.main === module) {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Central Server listening on port ${PORT}`);
  });
}

module.exports = app;