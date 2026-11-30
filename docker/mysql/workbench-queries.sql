-- Supply-Shield: useful queries for MySQL Workbench (or Adminer: http://127.0.0.1:8081).
-- Connection: the MySQL server configured in .env (default: localhost, port 3307, user root,
-- no password, i.e. Workbench's "Local instance"), schema `supply_shield`.
USE supply_shield;

-- 1. Risk trend of every project (one row per scan)
SELECT project, created_at, grade, risk_index, vulnerabilities, critical, high, gate_passed
FROM v_project_trends
ORDER BY project, created_at;

-- 2. Current risky packages per project (latest scan only), worst first
SELECT project, ecosystem, name, version, risk_level, risk_score, max_cvss, fix_version
FROM v_latest_risky_packages
ORDER BY risk_score DESC, project;

-- 3. Packages affecting the most projects (latest scans): fix these first
SELECT ecosystem, name, version, COUNT(DISTINCT project) AS projects, MAX(risk_score) AS worst_score
FROM v_latest_risky_packages
GROUP BY ecosystem, name, version
ORDER BY projects DESC, worst_score DESC
LIMIT 20;

-- 4. Known malicious packages or suspected typosquats ever seen
SELECT s.project, s.created_at, f.ecosystem, f.name, f.version, f.malicious, f.typosquat_target
FROM scan_findings f JOIN scans s ON s.id = f.scan_id
WHERE f.malicious = 1 OR f.typosquat_target IS NOT NULL
ORDER BY s.created_at DESC;

-- 5. Risk change between the last two scans of each project
SELECT project, last_index, previous_index, last_index - previous_index AS delta
FROM (
  SELECT project, risk_index AS last_index,
         LAG(risk_index) OVER (PARTITION BY project ORDER BY created_at) AS previous_index,
         ROW_NUMBER() OVER (PARTITION BY project ORDER BY created_at DESC) AS rn
  FROM scans
) t
WHERE rn = 1;

-- 6. OSV cache usage
SELECT LEFT(label, 2) AS kind, COUNT(*) AS entries, MIN(fetched_at) AS oldest, MAX(fetched_at) AS newest
FROM osv_cache
GROUP BY LEFT(label, 2);
