//! Pure-Rust Phase 24 Database DevOps engine:
//! - SQL migration safety validator (destructive DDL checks, unguarded DML, rollback readiness)
//! - Transaction-safe SQLite execution on managed database environments
//! - Isolated clone sandbox testing (`up_sql` + `test_sql` assertions + `down_sql` rollback verify)
//! - Live schema introspection (`sqlite_master` + `PRAGMA table_info`) & drift diffing

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqlIssue {
    pub severity: String, // "error" | "warning"
    pub rule: String,
    pub message: String,
    pub statement_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqlValidationReport {
    pub status: String, // "valid" | "warnings" | "blocked"
    pub statement_count: usize,
    pub has_rollback: bool,
    pub has_destructive: bool,
    pub issues: Vec<SqlIssue>,
    pub checksum_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnInfo {
    pub name: String,
    pub col_type: String,
    pub notnull: bool,
    pub pk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SchemaSnapshot {
    pub tables: BTreeMap<String, Vec<ColumnInfo>>,
    pub indexes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaDriftDiff {
    pub kind: String, // "missing_table" | "extra_table" | "column_mismatch" | "missing_index"
    pub object: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationTestReport {
    pub passed: bool,
    pub up_applied: bool,
    pub tests_passed: bool,
    pub rollback_verified: bool,
    pub schema_after_up: SchemaSnapshot,
    pub details: Vec<String>,
    pub error: String,
}

pub fn split_sql_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if !in_single && !in_double && c == '-' && chars.peek() == Some(&'-') {
            for nc in chars.by_ref() {
                if nc == '\n' {
                    break;
                }
            }
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            cur.push(c);
        } else if c == '"' && !in_single {
            in_double = !in_double;
            cur.push(c);
        } else if c == ';' && !in_single && !in_double {
            let t = cur.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

pub fn validate_migration_sql(
    up_sql: &str,
    down_sql: &str,
    allow_destructive: bool,
) -> SqlValidationReport {
    let stmts = split_sql_statements(up_sql);
    let mut issues = Vec::new();
    let mut has_destructive = false;

    if stmts.is_empty() {
        issues.push(SqlIssue {
            severity: "error".into(),
            rule: "DB-EMPTY".into(),
            message: "upSql contains no executable SQL statements".into(),
            statement_index: 0,
        });
    }

    for (idx, stmt) in stmts.iter().enumerate() {
        let up = stmt.to_ascii_uppercase();
        if up.contains("DROP TABLE") || up.contains("TRUNCATE ") || up.contains("DROP DATABASE") {
            has_destructive = true;
            issues.push(SqlIssue {
                severity: if allow_destructive {
                    "warning"
                } else {
                    "error"
                }
                .into(),
                rule: "DB-DROP".into(),
                message: "Destructive DROP/TRUNCATE statement requires allowDestructive=true"
                    .into(),
                statement_index: idx,
            });
        }
        if (up.starts_with("DELETE FROM") || up.starts_with("UPDATE ")) && !up.contains("WHERE") {
            has_destructive = true;
            issues.push(SqlIssue {
                severity: "error".into(),
                rule: "DB-NO-WHERE".into(),
                message: "Unqualified DELETE/UPDATE without WHERE clause is blocked".into(),
                statement_index: idx,
            });
        }
        if up.contains("ALTER TABLE") && up.contains("DROP COLUMN") {
            issues.push(SqlIssue {
                severity: "warning".into(),
                rule: "DB-DROP-COL".into(),
                message: "Dropping a column may break running application versions".into(),
                statement_index: idx,
            });
        }
    }

    let has_rollback = !split_sql_statements(down_sql).is_empty();
    if !has_rollback {
        issues.push(SqlIssue {
            severity: "warning".into(),
            rule: "DB-NO-DOWN".into(),
            message: "Migration omits downSql rollback script".into(),
            statement_index: 0,
        });
    }

    let has_errors = issues.iter().any(|i| i.severity == "error");
    let status = if has_errors {
        "blocked"
    } else if !issues.is_empty() {
        "warnings"
    } else {
        "valid"
    }
    .to_string();

    let checksum = hex::encode(Sha256::digest(
        format!("{up_sql}\n---\n{down_sql}").as_bytes(),
    ));

    SqlValidationReport {
        status,
        statement_count: stmts.len(),
        has_rollback,
        has_destructive,
        issues,
        checksum_sha256: checksum,
    }
}

pub fn introspect_sqlite_connection(conn: &Connection) -> Result<SchemaSnapshot, rusqlite::Error> {
    let mut tbl_stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let table_names: Vec<String> = tbl_stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;

    let mut tables = BTreeMap::new();
    for tname in table_names {
        let escaped = tname.replace('"', "\"\"");
        let mut pragma = conn.prepare(&format!("PRAGMA table_info(\"{escaped}\")"))?;
        let cols: Vec<ColumnInfo> = pragma
            .query_map([], |r| {
                Ok(ColumnInfo {
                    name: r.get(1)?,
                    col_type: r.get(2)?,
                    notnull: r.get::<_, i64>(3)? != 0,
                    pk: r.get::<_, i64>(5)? != 0,
                })
            })?
            .collect::<Result<_, _>>()?;
        tables.insert(tname, cols);
    }

    let mut idx_stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let indexes: Vec<String> = idx_stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;

    Ok(SchemaSnapshot { tables, indexes })
}

pub fn execute_sqlite_migration(
    db_path: &Path,
    sql: &str,
) -> Result<(SchemaSnapshot, i64), String> {
    if let Some(p) = db_path.parent() {
        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let mut conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let mut affected = 0i64;
    for stmt in split_sql_statements(sql) {
        let n = tx
            .execute(&stmt, [])
            .map_err(|e| format!("SQL error in `{stmt}`: {e}"))?;
        affected += n as i64;
    }
    let snap = introspect_sqlite_connection(&tx).map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok((snap, affected))
}

pub fn introspect_sqlite_file(db_path: &Path) -> Result<SchemaSnapshot, String> {
    if !db_path.exists() {
        return Ok(SchemaSnapshot::default());
    }
    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    introspect_sqlite_connection(&conn).map_err(|e| e.to_string())
}

/// Runs isolated sandbox migration testing on a cloned database:
/// 1) applies `up_sql`, 2) executes `test_sql` assertions, 3) runs `down_sql` rollback check.
pub fn run_sandbox_migration_test(
    source_db: Option<&Path>,
    up_sql: &str,
    down_sql: &str,
    test_sql: &str,
) -> MigrationTestReport {
    let seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("bytewharf-dbtest-{}-{seq}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return MigrationTestReport {
            passed: false,
            up_applied: false,
            tests_passed: false,
            rollback_verified: false,
            schema_after_up: SchemaSnapshot::default(),
            details: vec![],
            error: e.to_string(),
        };
    }
    let tmp_db = dir.join("sandbox.db");
    if let Some(src) = source_db
        && src.exists()
        && let Err(e) = std::fs::copy(src, &tmp_db)
    {
        return MigrationTestReport {
            passed: false,
            up_applied: false,
            tests_passed: false,
            rollback_verified: false,
            schema_after_up: SchemaSnapshot::default(),
            details: vec![],
            error: format!("failed cloning db for sandbox test: {e}"),
        };
    }

    let (snap, rows) = match execute_sqlite_migration(&tmp_db, up_sql) {
        Ok(r) => r,
        Err(e) => {
            return MigrationTestReport {
                passed: false,
                up_applied: false,
                tests_passed: false,
                rollback_verified: false,
                schema_after_up: SchemaSnapshot::default(),
                details: vec![],
                error: e,
            };
        }
    };
    let mut details = vec![format!(
        "up_sql applied cleanly ({rows} rows affected, {} tables)",
        snap.tables.len()
    )];

    let tests_passed = true;
    if !test_sql.trim().is_empty() {
        match Connection::open(&tmp_db) {
            Ok(conn) => {
                for stmt in split_sql_statements(test_sql) {
                    if stmt.trim_start().to_ascii_uppercase().starts_with("SELECT") {
                        match conn.query_row(&stmt, [], |r| {
                            Ok(match r.get_ref(0)? {
                                rusqlite::types::ValueRef::Null => Value::Null,
                                rusqlite::types::ValueRef::Integer(n) => json!(n),
                                rusqlite::types::ValueRef::Real(f) => json!(f),
                                rusqlite::types::ValueRef::Text(s) => {
                                    json!(String::from_utf8_lossy(s))
                                }
                                rusqlite::types::ValueRef::Blob(b) => json!(b.len()),
                            })
                        }) {
                            Ok(v)
                                if v == json!(0) || v == Value::Bool(false) || v == Value::Null =>
                            {
                                return MigrationTestReport {
                                    passed: false,
                                    up_applied: true,
                                    tests_passed: false,
                                    rollback_verified: false,
                                    schema_after_up: snap,
                                    details,
                                    error: format!("test assertion failed: `{stmt}` returned {v}"),
                                };
                            }
                            Ok(_) => details.push(format!("assertion passed: {stmt}")),
                            Err(e) => {
                                return MigrationTestReport {
                                    passed: false,
                                    up_applied: true,
                                    tests_passed: false,
                                    rollback_verified: false,
                                    schema_after_up: snap,
                                    details,
                                    error: format!("test query error `{stmt}`: {e}"),
                                };
                            }
                        }
                    } else if let Err(e) = conn.execute(&stmt, []) {
                        return MigrationTestReport {
                            passed: false,
                            up_applied: true,
                            tests_passed: false,
                            rollback_verified: false,
                            schema_after_up: snap,
                            details,
                            error: format!("test setup error `{stmt}`: {e}"),
                        };
                    }
                }
            }
            Err(e) => {
                return MigrationTestReport {
                    passed: false,
                    up_applied: true,
                    tests_passed: false,
                    rollback_verified: false,
                    schema_after_up: snap,
                    details,
                    error: e.to_string(),
                };
            }
        }
    }

    let mut rollback_verified = false;
    if !down_sql.trim().is_empty() {
        match execute_sqlite_migration(&tmp_db, down_sql) {
            Ok((after_down, _)) => {
                rollback_verified = true;
                details.push(format!(
                    "down_sql rollback succeeded ({} tables remaining)",
                    after_down.tables.len()
                ));
            }
            Err(e) => {
                return MigrationTestReport {
                    passed: false,
                    up_applied: true,
                    tests_passed,
                    rollback_verified: false,
                    schema_after_up: snap,
                    details,
                    error: format!("rollback verification failed: {e}"),
                };
            }
        }
    }

    MigrationTestReport {
        passed: tests_passed && (down_sql.trim().is_empty() || rollback_verified),
        up_applied: true,
        tests_passed,
        rollback_verified,
        schema_after_up: snap,
        details,
        error: String::new(),
    }
}

pub fn diff_schemas(expected: &SchemaSnapshot, actual: &SchemaSnapshot) -> Vec<SchemaDriftDiff> {
    let mut diffs = Vec::new();
    let exp_tables: BTreeSet<&String> = expected.tables.keys().collect();
    let act_tables: BTreeSet<&String> = actual.tables.keys().collect();

    for t in &exp_tables {
        if !act_tables.contains(t) {
            diffs.push(SchemaDriftDiff {
                kind: "missing_table".into(),
                object: (*t).clone(),
                detail: "Expected table was dropped or missing in live database".into(),
            });
            continue;
        }
        let ec = &expected.tables[*t];
        let ac = &actual.tables[*t];
        let exp_names: Vec<(&str, &str)> = ec
            .iter()
            .map(|c| (c.name.as_str(), c.col_type.as_str()))
            .collect();
        let act_names: Vec<(&str, &str)> = ac
            .iter()
            .map(|c| (c.name.as_str(), c.col_type.as_str()))
            .collect();
        if exp_names != act_names {
            diffs.push(SchemaDriftDiff {
                kind: "column_mismatch".into(),
                object: (*t).clone(),
                detail: format!("Expected columns {exp_names:?}, live has {act_names:?}"),
            });
        }
    }

    for t in &act_tables {
        if !exp_tables.contains(t) {
            diffs.push(SchemaDriftDiff {
                kind: "extra_table".into(),
                object: (*t).clone(),
                detail: "Unmanaged table created outside versioned migrations".into(),
            });
        }
    }

    for idx in &expected.indexes {
        if !actual.indexes.contains(idx) {
            diffs.push(SchemaDriftDiff {
                kind: "missing_index".into(),
                object: idx.clone(),
                detail: "Expected index missing in live database".into(),
            });
        }
    }
    diffs
}
