CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY, action TEXT, status TEXT, created REAL,
    updated REAL, result TEXT, progress TEXT, pid INTEGER, pgid INTEGER,
    create_time REAL);
CREATE TABLE IF NOT EXISTS events (
    cursor INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY, path TEXT, kind TEXT, created REAL);
CREATE TABLE IF NOT EXISTS diagnostic_output (
    id TEXT PRIMARY KEY, bytes INTEGER NOT NULL, active INTEGER NOT NULL,
    job_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auth_blocks (key TEXT PRIMARY KEY, status TEXT);
CREATE TABLE IF NOT EXISTS processes (
    id TEXT PRIMARY KEY, job_id TEXT, pid INTEGER, pgid INTEGER,
    create_time REAL, updated REAL);
