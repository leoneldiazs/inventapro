require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = Number(process.env.PORT || 4000);
const SESSION_TTL_HOURS = Number(process.env.SESSION_TTL_HOURS || 24);
app.use(cors());
app.use(express.json({ limit: "10mb" }));

const pool = new Pool({
  host: process.env.PGHOST || '127.0.0.1',
  port: Number(process.env.PGPORT || 5432),
  database: process.env.PGDATABASE || 'inventapro_db',
  user: process.env.PGUSER || 'inventapro_user',
  password: process.env.PGPASSWORD || '',
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000
});

pool.query(`ALTER TABLE counts ADD COLUMN IF NOT EXISTS count_type VARCHAR(20) DEFAULT 'Conteo'`).catch((e) => console.error('Migracion count_type:', e.message));


async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS companies (
      id SERIAL PRIMARY KEY,
      name VARCHAR(150) NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      company_id INTEGER NOT NULL REFERENCES companies(id),
      username VARCHAR(80) NOT NULL,
      full_name VARCHAR(150) NOT NULL,
      role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'contador')),
      password_hash TEXT NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CONSTRAINT users_company_username_key UNIQUE (company_id, username)
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token VARCHAR(128) PRIMARY KEY,
      company_id INTEGER NOT NULL REFERENCES companies(id),
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    );

    CREATE TABLE IF NOT EXISTS catalog (
      company_id INTEGER NOT NULL REFERENCES companies(id),
      code VARCHAR(100) NOT NULL,
      description TEXT NOT NULL,
      unit VARCHAR(50) NOT NULL DEFAULT 'Unidad',
      location VARCHAR(120) NOT NULL DEFAULT '',
      cost NUMERIC(14, 4) NOT NULL DEFAULT 0,
      system_stock NUMERIC(14, 4) NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (company_id, code)
    );

    CREATE TABLE IF NOT EXISTS counts (
      id SERIAL PRIMARY KEY,
      company_id INTEGER NOT NULL REFERENCES companies(id),
      user_id INTEGER NOT NULL REFERENCES users(id),
      counted_by_username VARCHAR(80) NOT NULL,
      counted_by_name VARCHAR(150) NOT NULL,
      code VARCHAR(100) NOT NULL,
      description TEXT NOT NULL,
      unit VARCHAR(50) NOT NULL DEFAULT 'Unidad',
      location VARCHAR(120) NOT NULL DEFAULT '',
      cost NUMERIC(14, 4) NOT NULL DEFAULT 0,
      system_stock NUMERIC(14, 4) NOT NULL DEFAULT 0,
      physical_stock NUMERIC(14, 4) NOT NULL DEFAULT 0,
      difference NUMERIC(14, 4) NOT NULL DEFAULT 0,
      total_cost NUMERIC(14, 4) NOT NULL DEFAULT 0,
      count_type VARCHAR(20) DEFAULT 'Conteo',
      counted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_users_company_id ON users(company_id);
    CREATE INDEX IF NOT EXISTS idx_catalog_company_id ON catalog(company_id);
    CREATE INDEX IF NOT EXISTS idx_counts_company_id ON counts(company_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_company_id ON sessions(company_id);
    CREATE INDEX IF NOT EXISTS idx_counts_counted_at ON counts(counted_at DESC);
    CREATE INDEX IF NOT EXISTS idx_counts_user ON counts(counted_by_username);
    CREATE INDEX IF NOT EXISTS idx_counts_code ON counts(code);
  `);
}

// Middleware de autenticación
async function requireAuth(req, res, next) {
  try {
    await pool.query('DELETE FROM sessions WHERE expires_at <= NOW()');

    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) {
      return res.status(401).json({ error: 'Token de sesión requerido' });
    }

    const result = await pool.query(
      `
      SELECT s.token, s.expires_at, u.id, u.company_id, u.username, u.full_name, u.role, u.active
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token = $1
      `,
      [token]
    );

    const row = result.rows[0];
    if (!row || new Date(row.expires_at) <= new Date() || !row.active) {
      return res.status(401).json({ error: 'Sesión inválida o usuario inactivo' });
    }

    req.user = {
      id: row.id,
      company_id: row.company_id,
      username: row.username,
      full_name: row.full_name,
      role: row.role
    };
    req.token = row.token;
    next();
  } catch (err) {
    console.error('Error en requireAuth:', err);
    res.status(500).json({ error: 'Error interno verificando sesión' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Acceso restringido a administradores' });
  }
  next();
}

// Estado inicial del administrador
app.get('/api/auth/setup-status', async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id FROM users WHERE role = 'admin' AND active = TRUE LIMIT 1"
    );
    res.json({ needsSetup: result.rowCount === 0 });
  } catch (err) {
    console.error('Error en setup-status:', err);
    res.status(500).json({ error: 'Error consultando estado inicial' });
  }
});

// Registro inicial del primer administrador
app.post('/api/auth/setup-admin', async (req, res) => {
  try {
    const existingAdmin = await pool.query(
      "SELECT id FROM users WHERE role = 'admin' AND active = TRUE LIMIT 1"
    );
    if (existingAdmin.rowCount > 0) {
      return res.status(409).json({ error: 'Ya existe un administrador configurado' });
    }

    const { username, full_name, password } = req.body || {};
    if (!username || !full_name || !password || String(password).length < 6) {
      return res.status(400).json({
        error: 'Completa usuario, nombre completo y contraseña (mínimo 6 caracteres)'
      });
    }

    const initialCompanyId = 1;
    const cleanUser = String(username).trim().toLowerCase();
    const exists = await pool.query(
      'SELECT id FROM users WHERE company_id = $1 AND LOWER(username) = LOWER($2)',
      [initialCompanyId, cleanUser]
    );
    if (exists.rowCount > 0) {
      return res.status(409).json({ error: 'Ese nombre de usuario ya existe' });
    }

    const createdUser = await pool.query(
      `
      INSERT INTO users (company_id, username, full_name, role, password_hash, active)
      VALUES ($1, $2, $3, 'admin', $4, TRUE)
      RETURNING id, company_id, username, full_name, role
      `,
      [initialCompanyId, cleanUser, String(full_name).trim(), hashPassword(String(password))]
    );

    const user = createdUser.rows[0];
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000);

    await pool.query(
      'INSERT INTO sessions (token, company_id, user_id, expires_at) VALUES ($1, $2, $3, $4)',
      [token, user.company_id, user.id, expiresAt]
    );

    res.status(201).json({ token, user });
  } catch (err) {
    console.error('Error en setup-admin:', err);
    res.status(500).json({ error: 'Error al crear el administrador inicial' });
  }
});

function verifyPassword(password, storedHash) {
  if (!password || !storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(String(password), salt, keyBuf.length);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: 'Ingresa usuario y contraseña' });
    }

    const cleanUser = String(username).trim().toLowerCase();
    const result = await pool.query(
      'SELECT id, company_id, username, full_name, role, password_hash, active FROM users WHERE LOWER(username) = LOWER($1) ORDER BY id ASC',
      [cleanUser]
    );

    const user = result.rows[0];
    if (!user || !verifyPassword(String(password), user.password_hash)) {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }

    if (!user.active) {
      return res.status(403).json({ error: 'Tu usuario está desactivado. Contacta al administrador.' });
    }

    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000);

    await pool.query(
      'INSERT INTO sessions (token, company_id, user_id, expires_at) VALUES ($1, $2, $3, $4)',
      [token, user.company_id, user.id, expiresAt]
    );

    res.json({
      token,
      user: {
        id: user.id,
        username: user.username,
        full_name: user.full_name,
        role: user.role
      }
    });
  } catch (err) {
    console.error('Error en login:', err);
    res.status(500).json({ error: 'Error al iniciar sesión' });
  }
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.post('/api/auth/logout', requireAuth, async (req, res) => {
  await pool.query('DELETE FROM sessions WHERE token = $1', [req.token]);
  res.json({ ok: true });
});

// Administración de usuarios (solo admin)
app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, company_id, username, full_name, role, active, created_at FROM users WHERE company_id = $1 ORDER BY id ASC',
      [req.user.company_id]
    );
    res.json({ users: result.rows });
  } catch (err) {
    console.error('Error listando usuarios:', err);
    res.status(500).json({ error: 'Error consultando usuarios' });
  }
});

app.post('/api/users', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { username, full_name, role, password } = req.body || {};
    if (!username || !full_name || !password || String(password).length < 6) {
      return res.status(400).json({
        error: 'Usuario, nombre completo y contraseña (mínimo 6 caracteres) son obligatorios'
      });
    }

    const cleanUser = String(username).trim().toLowerCase();
    const assignedRole = role === 'admin' ? 'admin' : 'contador';

    const exists = await pool.query(
      'SELECT id FROM users WHERE company_id = $1 AND LOWER(username) = LOWER($2)',
      [cleanUser]
    );
    if (exists.rowCount > 0) {
      return res.status(409).json({ error: 'El nombre de usuario ya está registrado' });
    }

    const created = await pool.query(
      `
      INSERT INTO users (company_id, username, full_name, role, password_hash, active)
      VALUES ($1, $2, $3, $4, $5, TRUE)
      RETURNING id, username, full_name, role, active, created_at
      `,
      [cleanUser, String(full_name).trim(), assignedRole, hashPassword(String(password))]
    );

    res.status(201).json({ user: created.rows[0] });
  } catch (err) {
    console.error('Error creando usuario:', err);
    res.status(500).json({ error: 'Error al registrar usuario' });
  }
});

app.patch('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = Number(req.params.id);
    const currentRes = await pool.query('SELECT * FROM users WHERE id = $1 AND company_id = $2', [userId, req.user.company_id]);
    const target = currentRes.rows[0];
    if (!target) {
      return res.status(404).json({ error: 'Usuario no encontrado' });
    }

    const { full_name, role, active, password } = req.body || {};
    if (userId === req.user.id && active === false) {
      return res.status(400).json({ error: 'No puedes desactivar tu propia cuenta activa' });
    }

    const nextName = full_name !== undefined ? String(full_name).trim() : target.full_name;
    const nextRole = role === 'admin' || role === 'contador' ? role : target.role;
    const nextActive = active !== undefined ? Boolean(active) : target.active;

    if (password) {
      if (String(password).length < 6) {
        return res.status(400).json({ error: 'La nueva contraseña debe tener al menos 6 caracteres' });
      }
      await pool.query(
        'UPDATE users SET full_name = $1, role = $2, active = $3, password_hash = $4 WHERE id = $5 AND company_id = $6',
        [nextName, nextRole, nextActive, hashPassword(String(password)), userId]
      );
    } else {
      await pool.query(
        'UPDATE users SET full_name = $1, role = $2, active = $3 WHERE id = $4 AND company_id = $5',
        [nextName, nextRole, nextActive, userId]
      );
    }

    if (!nextActive) {
      await pool.query('DELETE FROM sessions WHERE user_id = $1 AND company_id = $2', [userId, req.user.company_id]);
    }

    const updated = await pool.query(
      'SELECT id, company_id, username, full_name, role, active, created_at FROM users WHERE id = $1 AND company_id = $2',
      [userId, req.user.company_id]
    );
    res.json({ user: updated.rows[0] });
  } catch (err) {
    console.error('Error actualizando usuario:', err);
    res.status(500).json({ error: 'Error al actualizar usuario' });
  }
});

app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = Number(req.params.id);
    if (userId === req.user.id) {
      return res.status(400).json({ error: 'No puedes eliminar tu propio usuario en sesión' });
    }

    const hasCounts = await pool.query('SELECT id FROM counts WHERE user_id = $1 AND company_id = $2 LIMIT 1', [userId, req.user.company_id]);
    if (hasCounts.rowCount > 0) {
      return res.status(409).json({
        error: 'Este usuario ya tiene conteos registrados. Desactívalo en lugar de eliminarlo.'
      });
    }

    await pool.query('DELETE FROM sessions WHERE user_id = $1 AND company_id = $2', [userId, req.user.company_id]);
    const deleted = await pool.query('DELETE FROM users WHERE id = $1 AND company_id = $2 RETURNING id', [userId]);
    if (deleted.rowCount === 0) {
      return res.status(404).json({ error: 'Usuario no encontrado' });
    }

    res.json({ ok: true });
  } catch (err) {
    console.error('Error eliminando usuario:', err);
    res.status(500).json({ error: 'Error al eliminar usuario' });
  }
});

// Catálogo maestro y carga masiva desde Excel
app.get('/api/catalog', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT code, description, unit, location,
             cost::float8 AS cost,
             system_stock::float8 AS system_stock,
             updated_at
      FROM catalog
      WHERE company_id = $1
      ORDER BY code ASC
    `, [req.user.company_id]);
    res.json({ items: result.rows });
  } catch (err) {
    console.error('Error consultando catálogo:', err);
    res.status(500).json({ error: 'Error consultando catálogo' });
  }
});

app.get('/api/catalog/:code', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `
      SELECT code, description, unit, location,
             cost::float8 AS cost,
             system_stock::float8 AS system_stock,
             updated_at
      FROM catalog
      WHERE company_id = $1 AND LOWER(code) = LOWER($2)
      `,
      [req.user.company_id, String(req.params.code).trim()]
    );
    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'Producto no encontrado en catálogo' });
    }
    res.json({ item: result.rows[0] });
  } catch (err) {
    console.error('Error buscando producto:', err);
    res.status(500).json({ error: 'Error buscando producto' });
  }
});

app.post('/api/catalog/import', requireAuth, async (req, res) => {
  const { items, replace = false } = req.body || {};
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'El archivo no contiene filas válidas de productos' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    if (replace) {
      await client.query('DELETE FROM catalog WHERE company_id = $1', [req.user.company_id]);
    }

    const upsertSql = `
      INSERT INTO catalog (company_id, code, description, unit, location, cost, system_stock, updated_at)
      VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
      ON CONFLICT (company_id, code) DO UPDATE SET
        description = EXCLUDED.description,
        unit = EXCLUDED.unit,
        location = EXCLUDED.location,
        cost = EXCLUDED.cost,
        system_stock = EXCLUDED.system_stock,
        updated_at = NOW()
    `;

    let imported = 0;
    for (const row of items) {
      const code = String(row.code || '').trim();
      if (!code) continue;

      await client.query(upsertSql, [
        code,
        String(row.description || '').trim() || 'Sin descripción',
        String(row.unit || '').trim() || 'Unidad',
        String(row.location || '').trim(),
        Number(row.cost) || 0,
        Number(row.system_stock) || 0
      ]);
      imported += 1;
    }

    await client.query('COMMIT');
    res.json({ ok: true, imported });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('Error importando catálogo:', err);
    res.status(500).json({ error: 'Error al importar catálogo en PostgreSQL' });
  } finally {
    client.release();
  }
});

// Conteos físicos (historial multi-usuario)
app.get('/api/counts', requireAuth, async (req, res) => {
  try {
    const { user, search } = req.query;
    const conditions = ['company_id = $1'];
    const params = [req.user.company_id];

    if (user) {
      params.push(String(user).trim().toLowerCase());
      conditions.push(`LOWER(counted_by_username) = $${params.length}`);
    }

    if (search) {
      params.push(`%${String(search).trim()}%`);
      const idx = params.length;
      conditions.push(
        `(code ILIKE $${idx} OR description ILIKE $${idx} OR location ILIKE $${idx} OR counted_by_name ILIKE $${idx})`
      );
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const sql = `
      SELECT id, user_id, counted_by_username, counted_by_name, code, description,
             unit, location, COALESCE(count_type, 'Conteo') AS count_type,
             cost::float8 AS cost,
             system_stock::float8 AS system_stock,
             physical_stock::float8 AS physical_stock,
             difference::float8 AS difference,
             total_cost::float8 AS total_cost,
             counted_at
      FROM counts
      ${whereClause}
      ORDER BY id DESC
    `;

    const result = await pool.query(sql, params);
    res.json({ counts: result.rows });
  } catch (err) {
    console.error('Error listando conteos:', err);
    res.status(500).json({ error: 'Error consultando historial de conteos' });
  }
});

app.post('/api/counts', requireAuth, async (req, res) => {
  try {
    const { code, description, unit, location, cost, system_stock, physical_stock, count_type, tipo_conteo } = req.body || {};

    if (!code || physical_stock === undefined || physical_stock === null || physical_stock === '') {
      return res.status(400).json({ error: 'Código de producto y existencia física son obligatorios' });
    }

    const cleanCode = String(code).trim();
    const catRes = await pool.query('SELECT * FROM catalog WHERE company_id = $1 AND LOWER(TRIM(code)) = LOWER(TRIM($2))', [req.user.company_id, cleanCode]);
    const catalogItem = catRes.rows[0];

    const finalDesc = String(description || catalogItem?.description || '').trim();
    const finalUnit = String(unit || catalogItem?.unit || 'Unidad').trim();
    const finalLoc = String(location || catalogItem?.location || '').trim();
    const finalCost =
      cost !== undefined && cost !== '' ? Number(cost) : Number(catalogItem?.cost || 0);
    const finalSysStock =
      system_stock !== undefined && system_stock !== ''
        ? Number(system_stock)
        : Number(catalogItem?.system_stock || 0);
    const finalPhysStock = Number(physical_stock);

    if (Number.isNaN(finalCost) || Number.isNaN(finalSysStock) || Number.isNaN(finalPhysStock)) {
      return res.status(400).json({ error: 'Revisa que costo y existencias sean números válidos' });
    }

    const difference = finalPhysStock - finalSysStock;
    const totalCost = finalPhysStock * finalCost;

    const inserted = await pool.query(
      `
      INSERT INTO counts (company_id, 
        user_id, counted_by_username, counted_by_name, code, description,
        unit, location, cost, system_stock, physical_stock, difference, total_cost, count_type
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
      RETURNING id, user_id, counted_by_username, counted_by_name, code, description,
                unit, location,
                cost::float8 AS cost,
                system_stock::float8 AS system_stock,
                physical_stock::float8 AS physical_stock,
                difference::float8 AS difference,
                total_cost::float8 AS total_cost,
                COALESCE(count_type, 'Conteo') AS count_type,
                counted_at
      `,
      [
        req.user.company_id,
        req.user.id,
        req.user.username,
        req.user.full_name,
        cleanCode,
        finalDesc || 'Producto sin descripción',
        finalUnit,
        finalLoc,
        finalCost,
        finalSysStock,
        finalPhysStock,
        difference,
        totalCost,
        (String(count_type || tipo_conteo || 'Conteo').trim() === 'Recuento' ? 'Recuento' : 'Conteo')
      ]
    );

    res.status(201).json({ count: inserted.rows[0] });
  } catch (err) {
    console.error('Error guardando conteo:', err);
    res.status(500).json({ error: 'Error guardando el conteo en PostgreSQL' });
  }
});

app.patch('/api/counts/:id', requireAuth, async (req, res) => {
  try {
    const countId = Number(req.params.id);
    const existingRes = await pool.query('SELECT * FROM counts WHERE id = $1 AND company_id = $2', [countId, req.user.company_id]);
    const existing = existingRes.rows[0];
    if (!existing) {
      return res.status(404).json({ error: 'Registro de conteo no encontrado' });
    }

    if (req.user.role !== 'admin' && existing.user_id !== req.user.id) {
      return res.status(403).json({ error: 'Solo puedes editar tus propios conteos' });
    }

    const { description, unit, location, cost, system_stock, physical_stock } = req.body || {};
    const nextDesc = description !== undefined ? String(description).trim() : existing.description;
    const nextUnit = unit !== undefined ? String(unit).trim() : existing.unit;
    const nextLoc = location !== undefined ? String(location).trim() : existing.location;
    const nextCost = cost !== undefined ? Number(cost) : Number(existing.cost);
    const nextSys = system_stock !== undefined ? Number(system_stock) : Number(existing.system_stock);
    const nextPhys = physical_stock !== undefined ? Number(physical_stock) : Number(existing.physical_stock);
    const nextDiff = nextPhys - nextSys;
    const nextTotal = nextPhys * nextCost;

    const updated = await pool.query(
      `
      UPDATE counts
      SET description = $1, unit = $2, location = $3, cost = $4,
          system_stock = $5, physical_stock = $6, difference = $7, total_cost = $8
      WHERE id = $9 AND company_id = $10
      RETURNING id, user_id, counted_by_username, counted_by_name, code, description,
                unit, location,
                cost::float8 AS cost,
                system_stock::float8 AS system_stock,
                physical_stock::float8 AS physical_stock,
                difference::float8 AS difference,
                total_cost::float8 AS total_cost,
                counted_at
      `,
      [nextDesc, nextUnit, nextLoc, nextCost, nextSys, nextPhys, nextDiff, nextTotal, countId, req.user.company_id]
    );

    res.json({ count: updated.rows[0] });
  } catch (err) {
    console.error('Error actualizando conteo:', err);
    res.status(500).json({ error: 'Error actualizando el conteo' });
  }
});

app.delete('/api/counts/:id', requireAuth, async (req, res) => {
  try {
    const countId = Number(req.params.id);
    const existingRes = await pool.query('SELECT * FROM counts WHERE id = $1', [countId]);
    const existing = existingRes.rows[0];
    if (!existing) {
      return res.status(404).json({ error: 'Registro no encontrado' });
    }

    if (req.user.role !== 'admin' && existing.user_id !== req.user.id) {
      return res.status(403).json({
        error: 'Solo un administrador puede eliminar conteos de otros usuarios'
      });
    }

    await pool.query('DELETE FROM counts WHERE id = $1 AND company_id = $2', [countId, req.user.company_id]);
    res.json({ ok: true });
  } catch (err) {
    console.error('Error eliminando conteo:', err);
    res.status(500).json({ error: 'Error eliminando el conteo' });
  }
});

initDatabase()
  .then(() => {
    app.listen(PORT, '127.0.0.1', () => {
      console.log(`InventaPro API (PostgreSQL) escuchando en http://127.0.0.1:${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Error inicializando base de datos PostgreSQL:', err);
    process.exit(1);
  });
