/**
 * Simple Express Auth Server using sqlite3, bcrypt and JWT
 * - Register: POST /api/auth/register
 * - Login:    POST /api/auth/login
 * - Me:       GET  /api/auth/me  (requires Authorization: Bearer <token>)
 *
 * To run:
 * 1) npm install
 * 2) create .env from .env.example and set JWT_SECRET
 * 3) npm start
 */

require('dotenv').config();
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { body, validationResult } = require('express-validator');
const path = require('path');

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';
const DB_FILE = path.join(__dirname, 'data.db');

const app = express();

app.use(express.json());
app.use(cors({
  origin: '*'
}));

const db = new sqlite3.Database(DB_FILE, (err) => {
  if (err) {
    console.error('Failed opening database', err);
    process.exit(1);
  }
  console.log('Connected to SQLite DB:', DB_FILE);
});

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `, (err) => {
    if (err) console.error('Error creating users table', err);
  });
});

(async () => {
  // import faker correctly
  const { faker } = await import('@faker-js/faker');

  db.serialize(() => {
    db.run(`
      CREATE TABLE IF NOT EXISTS internships (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        company TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        skills TEXT,
        start_date DATE,
        end_date DATE,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `, (err) => {
      if (err) console.error('Error creating internships table', err);
      else {
        db.get('SELECT COUNT(*) AS count FROM internships', (err, row) => {
          if (err) return console.error(err);
          if (row.count === 0) {
            const stmt = db.prepare(`
              INSERT INTO internships (company, title, description, skills, start_date, end_date)
              VALUES (?, ?, ?, ?, ?, ?)
            `);
            for (let i = 0; i < 100; i++) {
              const company = faker.company.name();           // company name
              const title = faker.person.jobTitle();          // job title
              const description = faker.lorem.sentence();     // description
              const skills = faker.helpers.arrayElements(
                ['JavaScript', 'Python', 'React', 'Node.js', 'SQL', 'CSS', 'AWS'],
                faker.number.int({ min: 2, max: 5 })
              ).join(', ');
              const start = faker.date.soon({ days: 60 });
              const end = faker.date.soon({ days: 180, refDate: start });
              
              stmt.run(
                company,
                title,
                description,
                skills,
                start.toISOString().split('T')[0],
                end.toISOString().split('T')[0]
              );
            }
            stmt.finalize();
            console.log('Inserted 100 random internships');
          }
        });
      }
    });
  });
})();



function generateToken(user) {
  // keep payload small
  const payload = { id: user.id, email: user.email };
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ message: 'Missing Authorization header' });

  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return res.status(401).json({ message: 'Malformed Authorization header' });

  const token = parts[1];
  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) return res.status(401).json({ message: 'Invalid or expired token' });
    req.user = payload;
    next();
  });
}

/* ROUTES */

/**
 * Register
 * body: { name, email, password }
 */
app.post('/api/auth/register', [
  body('name').trim().isLength({ min: 2 }).withMessage('Name must be at least 2 chars'),
  body('email').isEmail().withMessage('Valid email required').normalizeEmail(),
  body('password').isLength({ min: 6 }).withMessage('Password must be at least 6 chars')
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { name, email, password } = req.body;

    // check existing user
    db.get('SELECT id FROM users WHERE email = ?', [email], async (err, row) => {
      if (err) {
        console.error('DB error', err);
        return res.status(500).json({ message: 'Database error' });
      }
      if (row) return res.status(409).json({ message: 'Email already registered' });

      const hashed = await bcrypt.hash(password, 10);
      db.run('INSERT INTO users (name, email, password) VALUES (?,?,?)', [name, email, hashed], function (err2) {
        if (err2) {
          console.error('Insert error', err2);
          return res.status(500).json({ message: 'Database insert error' });
        }
        const createdUser = { id: this.lastID, name, email };
        const token = generateToken(createdUser);
        return res.status(201).json({ user: createdUser, token });
      });
    });

  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

/**
 * Login
 * body: { email, password }
 */
app.post('/api/auth/login', [
  body('email').isEmail().withMessage('Valid email required').normalizeEmail(),
  body('password').notEmpty().withMessage('Password required')
], (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email, password } = req.body;

    db.get('SELECT id, name, email, password FROM users WHERE email = ?', [email], async (err, row) => {
      if (err) {
        console.error('DB error', err);
        return res.status(500).json({ message: 'Database error' });
      }
      if (!row) return res.status(401).json({ message: 'Invalid credentials' });

      const match = await bcrypt.compare(password, row.password);
      if (!match) return res.status(401).json({ message: 'Invalid credentials' });

      const user = { id: row.id, name: row.name, email: row.email };
      const token = generateToken(user);
      res.json({ user, token });
    });

  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

/**
 * Get current user
 * header: Authorization: Bearer <token>
 */
app.get('/api/auth/me', authenticateToken, (req, res) => {
  const userId = req.user.id;
  db.get('SELECT id, name, email, created_at FROM users WHERE id = ?', [userId], (err, row) => {
    if (err) {
      console.error('DB error', err);
      return res.status(500).json({ message: 'Database error' });
    }
    if (!row) return res.status(404).json({ message: 'User not found' });
    res.json({ user: row });
  });
});

/**
 * Get all internships
 * GET /api/internships
 */
app.get('/api/internships', (req, res) => {
  const sql = `
    SELECT id, company, title, description, skills, start_date, end_date, created_at
    FROM internships
    ORDER BY start_date ASC
  `;

  db.all(sql, [], (err, rows) => {
    if (err) {
      console.error('DB error', err);
      return res.status(500).json({ message: 'Database error' });
    }
    res.json({ internships: rows });
  });
});


const { exec } = require("child_process");

app.post("/api/ai/ask", async (req, res) => {
  const { message } = req.body;
  if (!message) return res.status(400).json({ error: "Message is required" });

  try {
    exec(`gemini " ${message} "`, { maxBuffer: 1024 * 500 }, (error, stdout, stderr) => {
      if (error) {
        console.error("Gemini CLI error:", error);
        return res.status(500).json({ error: "AI assistant failed" });
      }
      if (stderr) console.error("Gemini stderr:", stderr);

      res.json({ reply: stdout.trim() });
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});

function parseAIResponse(aiText) {
  const filters = {};
  aiText.split(";").forEach(pair => {
    const [key, value] = pair.split(":").map(s => s.trim());
    if (key && value) filters[key.toLowerCase()] = value;
  });
  // Convert duration to integer months if present
  if (filters.duration) filters.duration = parseInt(filters.duration);
  return filters;
}


app.post("/api/ai/filter-internships", async (req, res) => {
  const { message } = req.body;
  if (!message) return res.status(400).json({ error: "Message is required" });

  try {
    // Use Gemini CLI to process user query
    const { exec } = require("child_process");
    exec(`gemini "${message}"`, { maxBuffer: 1024 * 500 }, async (error, stdout, stderr) => {
      if (error) {
        console.error("Gemini CLI error:", error);
        return res.status(500).json({ error: "AI assistant failed" });
      }
      if (stderr) console.error("Gemini stderr:", stderr);

      const aiResponse = stdout.trim();


      // Example: Gemini outputs something like: "skills:React;location:Bangalore;duration:3"
      // You can parse AI instructions into a filter object
      const filters = aiResponse;

      // let sql = `SELECT * FROM internships WHERE 1=1`;
      // const params = [];

      // if (filters.skills) {
      //   sql += ` AND skills LIKE ?`;
      //   params.push(`%${filters.skills}%`);
      // }
      // if (filters.location) {
      //   sql += ` AND company LIKE ?`;
      //   params.push(`%${filters.location}%`);
      // }
      // if (filters.duration) {
      //   // Assuming duration in months
      //   sql += ` AND julianday(end_date) - julianday(start_date) <= ? * 30`;
      //   params.push(filters.duration);
      // }

      // sql += ` ORDER BY start_date ASC`;

      // db.all(sql, params, (err, rows) => {
      //   if (err) {
      //     console.error("DB error:", err);
      //     return res.status(500).json({ error: "Database error" });
      //   }
      //   res.json({ internships: rows });
      // });
      const markdownit = require('markdown-it')();

      const htmlOutput = markdownit.render(filters);
      res.json(htmlOutput)
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});



/* Simple health check */
app.get('/api/health', (req, res) => res.json({ ok: true }));

/* Start server */
app.listen(PORT, () => {
  console.log(`Auth server listening on http://localhost:${PORT}`);
});
