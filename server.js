// server.js
const uuidv4 = require('uuid').v4;
const express = require('express');
const { open } = require('sqlite');
const sqlite3 = require('sqlite3');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const dbPath = path.join(__dirname, 'hrms.db');

const app = express();
app.use(express.json());
app.use(cors());

let db;

const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '8h';
const PORT = process.env.PORT || 5000;

const initializeDBAndServer = async () => {
  try {
    db = await open({
      filename: dbPath,
      driver: sqlite3.Database,
    });

    // NOTE: You said tables are already created, so this file DOES NOT create tables.

    app.listen(PORT, () => {
      console.log(`Server Running at http://localhost:${PORT}`);
    });
  } catch (e) {
    console.log(`Error: ${e}`);
    process.exit(1);
  }
};

initializeDBAndServer();

/* ---------------------
   Helper: logging
   --------------------- */
async function writeLog({ userId = null, organisationId = null, action = '', meta = {} } = {}) {
  try {
    await db.run(
      `INSERT INTO logs (user_id, organisation_id, action, meta) VALUES (?, ?, ?, ?)`,
      [userId, organisationId, action, JSON.stringify(meta)]
    );
  } catch (e) {
    console.error('Failed to write log:', e);
  }
}

/* ---------------------
   Auth middleware
   --------------------- */
function authRequired(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).send("Authorization required");
  const token = authHeader.replace('Bearer ', '');
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).send("Invalid token");
  }
}

function requireRole(roles = []) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).send("Auth required");
    if (!roles.includes(req.user.role)) return res.status(403).send("Insufficient permissions");
    next();
  };
}

/* ---------------------
   Routes (public & protected)
   --------------------- */

/* Organisations - public (you may change to protected if desired) */
app.post('/organisations', async (request, response) => {
  try {
    const { name } = request.body;
    if (!name) return response.status(400).send("Name is required");
    const result = await db.run(`INSERT INTO organisations (name) VALUES (?)`, [name]);
    const id = result.lastID;
    await writeLog({ action: `Organisation created`, meta: { organisationId: id, name } });
    response.status(201).send({ id, name });
  } catch (e) {
    console.error(e);
    response.status(500).send("Server error");
  }
});

app.get('/', async (request, response) => {
  try {
    const sqlQuery = `SELECT * FROM organisations`;
    const executeQuery = await db.all(sqlQuery);
    response.send(executeQuery);
  } catch (e) {
    console.error(e);
    response.status(500).send("Server error");
  }
});

/* Create users (admin/hr/employee) - public (bootstrap). You can protect later */
app.post('/users', async (request, response) => {
  try {
    const { organisationId, email, password, name, role } = request.body;
    if (!organisationId || !email || !password) return response.status(400).send("organisationId, email and password required");

    const existenceQuery = `SELECT * FROM users WHERE email = ?`;
    const executeExistenceQuery = await db.get(existenceQuery, [email]);

    if (executeExistenceQuery) {
      response.status(400).send("User Already Exists");
      return;
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const createQuery = `INSERT INTO users (organisation_id, email, password_hash, name, role) VALUES (?, ?, ?, ?, ?)`;
    const result = await db.run(createQuery, [organisationId, email, hashedPassword, name || null, role || 'employee']);
    const id = result.lastID;
    await writeLog({ userId: id, organisationId, action: 'User Created', meta: { email, role } });
    response.status(201).send({ id, email });
  } catch (e) {
    console.error(e);
    response.status(500).send("Server error");
  }
});

/* list users (for debugging / admin) */
app.get('/userlist', async (request, response) => {
  try {
    const query = `SELECT id, organisation_id as organisationId, email, name, role, created_at FROM users`;
    const executeQuery = await db.all(query);
    response.send(executeQuery);
  } catch (e) {
    console.error(e);
    response.status(500).send("Server error");
  }
});

/* Login (same path you used: /api/auth/login) */
app.post('/api/auth/login', async (request, response) => {
  try {
    const { email, password } = request.body;
    if (!email || !password) return response.status(400).send("email and password required");

    const sqlQuery = `SELECT * FROM users WHERE email = ?`;
    const dbUser = await db.get(sqlQuery, [email]);

    if (!dbUser) {
      return response.status(400).send("Invalid Email");
    } else {
      const passwordMatched = await bcrypt.compare(password, dbUser.password_hash);
      if (passwordMatched) {
        // build token payload
        const payload = {
          id: dbUser.id,
          email: dbUser.email,
          organisationId: dbUser.organisation_id,
          role: dbUser.role
        };
        const token = jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
        await writeLog({ userId: dbUser.id, organisationId: dbUser.organisation_id, action: 'User logged in' });
        return response.status(200).send({ message: "Login Success", token, user: payload });
      } else {
        return response.status(400).send("Invalid Password");
      }
    }
  } catch (e) {
    console.error(e);
    response.status(500).send("Server error");
  }
});

/* ---------------------
   Protected: employees, teams, assignments, logs
   --------------------- */

/* EMPLOYEES */
app.get('/employees', authRequired, async (req, res) => {
  try {
    const rows = await db.all(`SELECT * FROM employees WHERE organisation_id = ?`, [req.user.organisationId]);
    res.send(rows);
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

app.get('/employees/:id', authRequired, async (req, res) => {
  try {
    const emp = await db.get(`SELECT * FROM employees WHERE id = ? AND organisation_id = ?`, [req.params.id, req.user.organisationId]);
    if (!emp) return res.status(404).send("Employee not found");
    res.send(emp);
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

app.post('/employees', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    const { first_name, last_name, email, phone, position } = req.body;
    const result = await db.run(
      `INSERT INTO employees (organisation_id, first_name, last_name, email, phone, position) VALUES (?, ?, ?, ?, ?, ?)`,
      [req.user.organisationId, first_name, last_name, email, phone, position]
    );
    const id = result.lastID;
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Employee created', meta: { employeeId: id } });
    res.status(201).send({ id });
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

app.put('/employees/:id', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    const { first_name, last_name, email, phone, position } = req.body;
    await db.run(
      `UPDATE employees SET first_name = ?, last_name = ?, email = ?, phone = ?, position = ? WHERE id = ? AND organisation_id = ?`,
      [first_name, last_name, email, phone, position, req.params.id, req.user.organisationId]
    );
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Employee updated', meta: { employeeId: req.params.id } });
    res.send("Employee updated");
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

app.delete('/employees/:id', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    await db.run(`DELETE FROM employees WHERE id = ? AND organisation_id = ?`, [req.params.id, req.user.organisationId]);
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Employee deleted', meta: { employeeId: req.params.id } });
    res.send("Employee deleted");
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

/* TEAMS */
app.get('/teams', authRequired, async (req, res) => {
  try {
    const rows = await db.all(`SELECT * FROM teams WHERE organisation_id = ?`, [req.user.organisationId]);
    res.send(rows);
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

app.post('/teams', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    const { name, description } = req.body;
    const result = await db.run(`INSERT INTO teams (organisation_id, name, description) VALUES (?, ?, ?)`, [req.user.organisationId, name, description]);
    const id = result.lastID;
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Team created', meta: { teamId: id } });
    res.status(201).send({ id });
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

app.put('/teams/:id', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    const { name, description } = req.body;
    await db.run(`UPDATE teams SET name = ?, description = ? WHERE id = ? AND organisation_id = ?`, [name, description, req.params.id, req.user.organisationId]);
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Team updated', meta: { teamId: req.params.id } });
    res.send("Team updated");
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

app.delete('/teams/:id', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    await db.run(`DELETE FROM teams WHERE id = ? AND organisation_id = ?`, [req.params.id, req.user.organisationId]);
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Team deleted', meta: { teamId: req.params.id } });
    res.send("Team deleted");
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

/* ASSIGN / UNASSIGN employees to teams */
app.post('/teams/:teamId/assign', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    const { employeeId } = req.body;
    const teamId = req.params.teamId;

    // ensure team and employee belong to same organisation
    const team = await db.get(`SELECT * FROM teams WHERE id = ? AND organisation_id = ?`, [teamId, req.user.organisationId]);
    const emp = await db.get(`SELECT * FROM employees WHERE id = ? AND organisation_id = ?`, [employeeId, req.user.organisationId]);
    if (!team || !emp) return res.status(400).send("Team or Employee not found in your organisation");

    // insert (unique constraint assumed in DB schema to prevent duplicates)
    await db.run(`INSERT INTO employee_teams (employee_id, team_id) VALUES (?, ?)`, [employeeId, teamId]);
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Assigned employee to team', meta: { employeeId, teamId } });
    res.send("Assigned");
  } catch (e) {
    console.error(e);
    // likely constraint violation (already assigned) or other error
    res.status(400).send("Assignment failed or already exists");
  }
});

app.post('/teams/:teamId/unassign', authRequired, requireRole(['admin', 'hr']), async (req, res) => {
  try {
    const { employeeId } = req.body;
    const teamId = req.params.teamId;
    await db.run(`DELETE FROM employee_teams WHERE employee_id = ? AND team_id = ?`, [employeeId, teamId]);
    await writeLog({ userId: req.user.id, organisationId: req.user.organisationId, action: 'Unassigned employee from team', meta: { employeeId, teamId } });
    res.send("Unassigned");
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

/* Get team members */
app.get('/teams/:teamId/employees', authRequired, async (req, res) => {
  try {
    const teamId = req.params.teamId;
    const rows = await db.all(`
      SELECT e.*
      FROM employees e
      JOIN employee_teams et ON e.id = et.employee_id
      WHERE et.team_id = ? AND e.organisation_id = ?
    `, [teamId, req.user.organisationId]);
    res.send(rows);
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

/* Get teams for an employee */
app.get('/employees/:empId/teams', authRequired, async (req, res) => {
  try {
    const empId = req.params.empId;
    const rows = await db.all(`
      SELECT t.*
      FROM teams t
      JOIN employee_teams et ON t.id = et.team_id
      JOIN employees e ON e.id = et.employee_id
      WHERE e.id = ? AND e.organisation_id = ?
    `, [empId, req.user.organisationId]);
    res.send(rows);
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

/* Logs - admin only */
app.get('/logs', authRequired, requireRole(['admin']), async (req, res) => {
  try {
    const logs = await db.all(`SELECT * FROM logs WHERE organisation_id = ? ORDER BY timestamp DESC LIMIT 1000`, [req.user.organisationId]);
    res.send(logs);
  } catch (e) {
    console.error(e);
    res.status(500).send("Server error");
  }
});

/* Simple health */
app.get('/health', (req, res) => res.send({ ok: true }));

/* End of server.js */
