//! S2-B 应用 schema 命名、受限迁移 SQL 静态校验、单事务迁移器、内省校验与自动 FORCE RLS
//! （ADR 0109 §5.1、§6.2、§7.4）。

use super::super::PlatformError;
use super::manifest::{app_err, app_schema_name, AppManifest};
use super::package::VerifiedAppPackage;
use super::runtime::AppRuntimeRegistry;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use tokio_postgres::{Client, Transaction};

fn migration_err(message: impl Into<String>) -> PlatformError {
    app_err("app.migration", message.into())
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn qualified(schema: &str, table: &str) -> String {
    format!("{}.{}", quote_ident(schema), quote_ident(table))
}

/// 应用迁移 SQL 校验通过的公开入口（供测试与包预检使用）。
pub fn validate_app_migration_sql(
    sql: &str,
    schema: &str,
    collections: &[String],
) -> Result<(), PlatformError> {
    validate_migration_sql(sql, schema, collections)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    QuotedIdent(String),
    StringLit,
    Number,
    Symbol(char),
}

impl Token {
    fn ident_text(&self) -> Option<&str> {
        match self {
            Token::Word(text) | Token::QuotedIdent(text) => Some(text),
            _ => None,
        }
    }

    fn is_word(&self, expected: &str) -> bool {
        matches!(self, Token::Word(text) if text == expected)
    }

    fn is_symbol(&self, expected: char) -> bool {
        matches!(self, Token::Symbol(ch) if *ch == expected)
    }
}

fn tokenize_sql(sql: &str) -> Result<Vec<Token>, PlatformError> {
    let bytes = sql.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if byte == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(migration_err("迁移 SQL 注释未闭合"));
            }
            continue;
        }
        if byte == b'\'' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err(migration_err("迁移 SQL 字符串未闭合"));
            }
            tokens.push(Token::StringLit);
            continue;
        }
        if byte == b'"' {
            i += 1;
            let mut value = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        value.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = sql[i..]
                        .chars()
                        .next()
                        .ok_or_else(|| migration_err("迁移 SQL 非法字符"))?;
                    value.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(migration_err("迁移 SQL 标识符未闭合"));
            }
            tokens.push(Token::QuotedIdent(value));
            continue;
        }
        if byte == b'$' {
            let rest = &sql[i..];
            let after = &rest[1..];
            let Some(end) = after.find('$') else {
                return Err(migration_err("迁移 SQL 不允许位置参数或非法美元符"));
            };
            let tag_body = &after[..end];
            if !tag_body
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
            {
                return Err(migration_err("迁移 SQL 美元引号非法"));
            }
            let delimiter = format!("${tag_body}$");
            let start = i + delimiter.len();
            let Some(close_rel) = sql[start..].find(&delimiter) else {
                return Err(migration_err("迁移 SQL 美元引号未闭合"));
            };
            i = start + close_rel + delimiter.len();
            tokens.push(Token::StringLit);
            continue;
        }
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token::Word(sql[start..i].to_ascii_lowercase()));
            continue;
        }
        if byte.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            if sql[start..i].matches('.').count() > 1 {
                return Err(migration_err("迁移 SQL 数字非法"));
            }
            tokens.push(Token::Number);
            continue;
        }
        let ch = sql[i..]
            .chars()
            .next()
            .ok_or_else(|| migration_err("迁移 SQL 非法字符"))?;
        if ch.is_ascii_graphic() {
            tokens.push(Token::Symbol(ch));
            i += ch.len_utf8();
            continue;
        }
        return Err(migration_err("迁移 SQL 含非 ASCII 控制或不可见字符"));
    }
    Ok(tokens)
}

const FORBIDDEN_WORDS: &[&str] = &[
    "begin",
    "commit",
    "rollback",
    "savepoint",
    "release",
    "set",
    "reset",
    "vacuum",
    "truncate",
    "drop",
    "grant",
    "revoke",
    "do",
    "call",
    "execute",
    "prepare",
    "deallocate",
    "discard",
    "listen",
    "notify",
    "unlisten",
    "copy",
    "concurrently",
    "security",
    "role",
    "owner",
    "rename",
    "reindex",
    "cluster",
    "lock",
    "checkpoint",
    "load",
    "select",
    "insert",
    "merge",
    "with",
    "returning",
    "refresh",
    "attach",
    "detach",
    "tablespace",
    "temp",
    "temporary",
    "unlogged",
    "inherits",
    "partition",
    "serial",
    "bigserial",
    "smallserial",
    "generated",
    "identity",
    "nextval",
    "setval",
    "currval",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_sleep",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "set_config",
    "current_setting",
    "dblink",
    "lo_import",
    "lo_export",
    "lo_create",
    "lo_from_bytea",
    "alter",
];

fn is_dangerous_function(name: &str) -> bool {
    matches!(
        name,
        "nextval"
            | "setval"
            | "currval"
            | "pg_read_file"
            | "pg_read_binary_file"
            | "pg_ls_dir"
            | "pg_sleep"
            | "pg_terminate_backend"
            | "pg_cancel_backend"
            | "set_config"
            | "current_setting"
            | "dblink"
            | "lo_import"
            | "lo_export"
            | "lo_create"
            | "lo_from_bytea"
    )
}

fn lookup_table_name(
    tokens: &[Token],
    pos: usize,
    schema: &str,
    collections: &[String],
    allow_unqualified: bool,
) -> Result<usize, PlatformError> {
    let Some(first) = tokens.get(pos).and_then(Token::ident_text) else {
        return Err(migration_err("迁移 SQL 缺少对象名"));
    };
    if tokens
        .get(pos + 1)
        .is_some_and(|token| token.is_symbol('.'))
    {
        let Some(second) = tokens.get(pos + 2).and_then(Token::ident_text) else {
            return Err(migration_err("迁移 SQL 对象名非法"));
        };
        if first != schema || !collections.iter().any(|name| name == second) {
            return Err(migration_err("迁移 SQL 引用了未声明或跨 schema 的对象"));
        }
        return Ok(pos + 3);
    }
    if allow_unqualified {
        if !collections.iter().any(|name| name == first) {
            return Err(migration_err("迁移 SQL 引用了未声明对象"));
        }
        return Ok(pos + 1);
    }
    let _ = first;
    Err(migration_err("迁移 SQL 的对象必须显式限定应用 schema"))
}

fn validate_statement(
    tokens: &[Token],
    schema: &str,
    collections: &[String],
) -> Result<(), PlatformError> {
    let Some(first) = tokens.first() else {
        return Ok(());
    };
    if !matches!(first, Token::Word(_)) {
        return Err(migration_err("迁移 SQL 语句非法"));
    }
    let mut idx = 1usize;
    if first.is_word("create") {
        if tokens.get(idx).is_some_and(|t| t.is_word("table")) {
            idx += 1;
            if tokens.get(idx).is_some_and(|t| t.is_word("if"))
                && tokens.get(idx + 1).is_some_and(|t| t.is_word("not"))
                && tokens.get(idx + 2).is_some_and(|t| t.is_word("exists"))
            {
                idx += 3;
            }
            let _ = lookup_table_name(tokens, idx, schema, collections, false)?;
            return Ok(());
        }
        let mut unique = false;
        if tokens.get(idx).is_some_and(|t| t.is_word("unique")) {
            unique = true;
            idx += 1;
        }
        let _ = unique;
        if tokens.get(idx).is_some_and(|t| t.is_word("index")) {
            idx += 1;
            if tokens.get(idx).is_some_and(|t| t.is_word("if"))
                && tokens.get(idx + 1).is_some_and(|t| t.is_word("not"))
                && tokens.get(idx + 2).is_some_and(|t| t.is_word("exists"))
            {
                idx += 3;
            }
            // 索引名可带应用 schema 前缀或为简单标识符。
            let Some(index_name) = tokens.get(idx).and_then(Token::ident_text) else {
                return Err(migration_err("迁移 SQL 缺少索引名"));
            };
            idx += 1;
            if tokens.get(idx).is_some_and(|t| t.is_symbol('.')) {
                if index_name != schema {
                    return Err(migration_err("迁移 SQL 索引名跨 schema"));
                }
                if tokens.get(idx + 1).and_then(Token::ident_text).is_none() {
                    return Err(migration_err("迁移 SQL 索引名非法"));
                }
                idx += 2;
            }
            if !tokens.get(idx).is_some_and(|t| t.is_word("on")) {
                return Err(migration_err("迁移 SQL CREATE INDEX 缺少 ON"));
            }
            idx += 1;
            let _ = lookup_table_name(tokens, idx, schema, collections, false)?;
            return Ok(());
        }
        return Err(migration_err("迁移 SQL 只允许 CREATE TABLE / CREATE INDEX"));
    }
    if first.is_word("alter") {
        if !tokens.get(idx).is_some_and(|t| t.is_word("table")) {
            return Err(migration_err("迁移 SQL 只允许 ALTER TABLE ADD COLUMN"));
        }
        idx += 1;
        if tokens.get(idx).is_some_and(|t| t.is_word("if"))
            && tokens.get(idx + 1).is_some_and(|t| t.is_word("exists"))
        {
            idx += 2;
        }
        idx = lookup_table_name(tokens, idx, schema, collections, false)?;
        if !tokens.get(idx).is_some_and(|t| t.is_word("add")) {
            return Err(migration_err("迁移 SQL 只允许 ALTER TABLE ADD COLUMN"));
        }
        idx += 1;
        if !tokens.get(idx).is_some_and(|t| t.is_word("column")) {
            return Err(migration_err("迁移 SQL 只允许显式 ADD COLUMN"));
        }
        idx += 1;
        if tokens.get(idx).and_then(Token::ident_text).is_none() {
            return Err(migration_err("迁移 SQL ADD COLUMN 缺少列名"));
        }
        return Ok(());
    }
    Err(migration_err("迁移 SQL 含不允许的顶层语句"))
}

fn validate_migration_sql(
    sql: &str,
    schema: &str,
    collections: &[String],
) -> Result<(), PlatformError> {
    if sql.len() > 262_144 {
        return Err(migration_err("单个迁移 SQL 超过 256 KiB"));
    }
    if sql.trim().is_empty() {
        return Err(migration_err("迁移 SQL 不能为空"));
    }
    let tokens = tokenize_sql(sql)?;
    if tokens.is_empty() {
        return Err(migration_err("迁移 SQL 不能为空"));
    }
    // 全局禁用词/危险函数/跨 schema 引用检查（字符串与注释已被隔离）。
    let mut i = 0usize;
    while i < tokens.len() {
        let token = &tokens[i];
        if let Token::Word(word) = token {
            if word != "alter" && FORBIDDEN_WORDS.contains(&word.as_str()) {
                return Err(migration_err("迁移 SQL 包含被禁止的关键字"));
            }
            if word == "alter" && i != 0 {
                // ALTER 只能作为语句首词。
                let prev_is_semicolon =
                    matches!(tokens.get(i.wrapping_sub(1)), Some(Token::Symbol(';')));
                if !prev_is_semicolon {
                    return Err(migration_err("迁移 SQL 包含被禁止的关键字"));
                }
            }
            if is_dangerous_function(word)
                || (tokens.get(i + 1).is_some_and(|next| next.is_symbol('('))
                    && matches!(
                        word.as_str(),
                        "pg_read_file"
                            | "pg_sleep"
                            | "nextval"
                            | "setval"
                            | "currval"
                            | "set_config"
                            | "current_setting"
                    ))
            {
                return Err(migration_err("迁移 SQL 调用了被禁止的函数"));
            }
            if word == "references" || word == "on" {
                // REFERENCES 目标必须显式限定应用 schema 且为声明集合（ON 后若是 DELETE/UPDATE 则跳过）。
            }
            if word == "references" {
                let _ = lookup_table_name(&tokens, i + 1, schema, collections, false)?;
            }
            if word.starts_with("hivepost_app_") && word != schema {
                return Err(migration_err("迁移 SQL 引用了其他应用 schema"));
            }
            if word == "hivepost_platform" {
                return Err(migration_err("迁移 SQL 不得访问平台 schema"));
            }
        }
        if let Token::QuotedIdent(ident) = token {
            if ident.starts_with("hivepost_app_") && ident != schema {
                return Err(migration_err("迁移 SQL 引用了其他应用 schema"));
            }
            if ident == "hivepost_platform" {
                return Err(migration_err("迁移 SQL 不得访问平台 schema"));
            }
        }
        if tokens.get(i).is_some_and(|t| t.is_symbol('.')) {
            // 检查任意限定名 x.y 的首段。
            if i > 0 {
                if let Some(first) = tokens[i - 1].ident_text() {
                    if first != schema {
                        return Err(migration_err("迁移 SQL 引用了其他 schema 或非法限定名"));
                    }
                }
            }
        }
        i += 1;
    }
    // 按顶层分号切分语句并校验白名单语法。
    let mut start = 0usize;
    for end in 0..=tokens.len() {
        let is_end = end == tokens.len() || matches!(tokens.get(end), Some(Token::Symbol(';')));
        if is_end {
            let slice = &tokens[start..end];
            if !slice.is_empty() {
                validate_statement(slice, schema, collections)?;
            }
            start = end + 1;
        }
    }
    Ok(())
}

fn rls_policy_ddl(schema: &str, collection: &str) -> String {
    let table = qualified(schema, collection);
    let policy = quote_ident(&format!("{collection}_workspace_scope"));
    format!(
        "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;\n\
         ALTER TABLE {table} FORCE ROW LEVEL SECURITY;\n\
         DROP POLICY IF EXISTS {policy} ON {table};\n\
         CREATE POLICY {policy} ON {table} FOR ALL\n\
         USING (hivepost_platform.rls_scope_kind() = 'maintenance' OR \
                (hivepost_platform.rls_scope_kind() = 'workspace' AND \
                 workspace_id = hivepost_platform.rls_workspace_id()))\n\
         WITH CHECK (hivepost_platform.rls_scope_kind() = 'maintenance' OR \
                (hivepost_platform.rls_scope_kind() = 'workspace' AND \
                 workspace_id = hivepost_platform.rls_workspace_id()));"
    )
}

async fn validate_app_schema_introspection(
    tx: &Transaction<'_>,
    schema: &str,
    manifest: &AppManifest,
) -> Result<(), PlatformError> {
    let schema_oid: Option<u32> = tx
        .query_opt(
            "SELECT oid::oid::bigint FROM pg_namespace WHERE nspname = $1",
            &[&schema],
        )
        .await
        .map_err(|_| migration_err("应用 schema 内省失败"))?
        .map(|row| row.get::<_, i64>(0) as u32);
    let Some(_) = schema_oid else {
        return Err(migration_err("应用 schema 不存在"));
    };

    let declared: Vec<String> = manifest
        .collections
        .iter()
        .map(|c| c.name.clone())
        .collect();
    let rel_rows = tx
        .query(
            "SELECT c.relname::text, c.relkind::text FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1",
            &[&schema],
        )
        .await
        .map_err(|_| migration_err("应用 schema 对象内省失败"))?;
    let mut tables = Vec::new();
    for row in rel_rows {
        let name: String = row.get(0);
        let kind: String = row.get(1);
        match kind.as_str() {
            "r" => {
                if !declared.contains(&name) {
                    return Err(migration_err("应用 schema 含未声明表"));
                }
                tables.push(name);
            }
            "i" => {}
            _ => return Err(migration_err("应用 schema 含禁止对象类型")),
        }
    }
    for collection in &declared {
        if !tables.contains(collection) {
            return Err(migration_err("应用 schema 缺少声明集合表"));
        }
    }

    let function_count: i64 = tx
        .query_one(
            "SELECT count(*)::bigint FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1",
            &[&schema],
        )
        .await
        .map_err(|_| migration_err("应用 schema 函数内省失败"))?
        .get(0);
    if function_count != 0 {
        return Err(migration_err("应用 schema 不允许函数"));
    }
    let trigger_count: i64 = tx
        .query_one(
            "SELECT count(*)::bigint FROM pg_trigger t \
             JOIN pg_class c ON c.oid = t.tgrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND NOT t.tgisinternal",
            &[&schema],
        )
        .await
        .map_err(|_| migration_err("应用 schema 触发器内省失败"))?
        .get(0);
    if trigger_count != 0 {
        return Err(migration_err("应用 schema 不允许触发器"));
    }
    let extension_count: i64 = tx
        .query_one(
            "SELECT count(*)::bigint FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE n.nspname = $1",
            &[&schema],
        )
        .await
        .map_err(|_| migration_err("应用 schema 扩展内省失败"))?
        .get(0);
    if extension_count != 0 {
        return Err(migration_err("应用 schema 不允许扩展"));
    }

    for collection in &declared {
        let workspace_col = tx
            .query_opt(
                "SELECT data_type::text, is_nullable::text FROM information_schema.columns \
                 WHERE table_schema = $1 AND table_name = $2 AND column_name = 'workspace_id'",
                &[&schema, collection],
            )
            .await
            .map_err(|_| migration_err("应用表列内省失败"))?;
        let Some(row) = workspace_col else {
            return Err(migration_err("集合表缺少 workspace_id"));
        };
        let data_type: String = row.get(0);
        let nullable: String = row.get(1);
        if data_type != "text" || nullable != "NO" {
            return Err(migration_err("集合表 workspace_id 必须为 TEXT NOT NULL"));
        }

        let constraint_rows = tx
            .query(
                "SELECT c.conname::text, c.contype::text, \
                 ARRAY(SELECT a.attname::text FROM unnest(c.conkey) AS k(attnum) \
                       JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum \
                       ORDER BY a.attname)::text[], \
                 fn.nspname::text, fc.relname::text, \
                 CASE WHEN c.confrelid = 0 THEN ARRAY[]::text[] ELSE \
                 ARRAY(SELECT a.attname::text FROM unnest(c.confkey) AS k(attnum) \
                       JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum \
                       ORDER BY a.attname) END::text[] \
                 FROM pg_constraint c \
                 JOIN pg_class tc ON tc.oid = c.conrelid \
                 JOIN pg_namespace tn ON tn.oid = tc.relnamespace \
                 LEFT JOIN pg_class fc ON fc.oid = c.confrelid \
                 LEFT JOIN pg_namespace fn ON fn.oid = fc.relnamespace \
                 WHERE tn.nspname = $1 AND tc.relname = $2",
                &[&schema, collection],
            )
            .await
            .map_err(|_| migration_err("应用表约束内省失败"))?;
        for row in constraint_rows {
            let contype: String = row.get(1);
            let local_cols: Vec<String> = row.get(2);
            let ref_schema: Option<String> = row.get(3);
            let ref_table: Option<String> = row.get(4);
            let ref_cols: Vec<String> = row.get(5);
            match contype.as_str() {
                "p" | "u" => {
                    if !local_cols.contains(&"workspace_id".to_string()) {
                        return Err(migration_err("主键/唯一约束必须包含 workspace_id"));
                    }
                }
                "f" => {
                    if !local_cols.contains(&"workspace_id".to_string())
                        || !ref_cols.contains(&"workspace_id".to_string())
                    {
                        return Err(migration_err("外键必须包含 workspace_id"));
                    }
                    if ref_schema.as_deref() != Some(schema)
                        || !ref_table
                            .as_deref()
                            .is_some_and(|name| declared.iter().any(|item| item == name))
                    {
                        return Err(migration_err("外键不得跨 schema 或引用未声明表"));
                    }
                }
                "c" => {}
                _ => return Err(migration_err("应用表存在不允许的约束类型")),
            }
        }

        let unique_indexes = tx
            .query(
                "SELECT i.relname::text, \
                 ARRAY(SELECT a.attname::text FROM unnest(ix.indkey) AS k(attnum) \
                       JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.attnum \
                       WHERE k.attnum > 0 ORDER BY a.attname)::text[] \
                 FROM pg_index ix \
                 JOIN pg_class t ON t.oid = ix.indrelid \
                 JOIN pg_namespace n ON n.oid = t.relnamespace \
                 JOIN pg_class i ON i.oid = ix.indexrelid \
                 WHERE n.nspname = $1 AND t.relname = $2 AND ix.indisunique",
                &[&schema, collection],
            )
            .await
            .map_err(|_| migration_err("应用表唯一索引内省失败"))?;
        for row in unique_indexes {
            let cols: Vec<String> = row.get(1);
            if !cols.contains(&"workspace_id".to_string()) {
                return Err(migration_err("唯一索引必须包含 workspace_id"));
            }
        }

        let rls_row = tx
            .query_opt(
                "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_class c \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relname = $2",
                &[&schema, collection],
            )
            .await
            .map_err(|_| migration_err("应用表 RLS 内省失败"))?
            .ok_or_else(|| migration_err("集合表不存在"))?;
        let enabled: bool = rls_row.get(0);
        let forced: bool = rls_row.get(1);
        if !enabled || !forced {
            return Err(migration_err("集合表必须 ENABLE + FORCE RLS"));
        }
        let policy_name = format!("{collection}_workspace_scope");
        let policy_count: i64 = tx
            .query_one(
                "SELECT count(*)::bigint FROM pg_policy p \
                 JOIN pg_class c ON c.oid = p.polrelid \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relname = $2 AND p.polname = $3 AND p.polcmd::text = '*'",
                &[&schema, collection, &policy_name],
            )
            .await
            .map_err(|_| migration_err("应用表策略内省失败"))?
            .get(0);
        if policy_count != 1 {
            return Err(migration_err(
                "集合表缺少自动生成的 workspace/maintenance 策略",
            ));
        }
    }
    Ok(())
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn migration_history_matches_manifest(
    history: &[(i32, String, String, bool, String)],
    manifest: &AppManifest,
) -> Result<usize, PlatformError> {
    if history.len() > manifest.migrations.len() {
        return Err(migration_err("已应用迁移超出清单声明"));
    }
    for (idx, (version, name, checksum, destructive, sql_text)) in history.iter().enumerate() {
        let expected = &manifest.migrations[idx];
        if *version != expected.version as i32
            || name != &expected.name
            || checksum != &expected.sha256
            || *destructive != expected.destructive
        {
            return Err(migration_err("已应用迁移历史与清单不一致"));
        }
        if sha256_hex_bytes(sql_text.as_bytes()) != *checksum {
            return Err(migration_err("已应用迁移原文校验和不一致"));
        }
    }
    Ok(history.len())
}

async fn load_migration_history(
    tx: &Transaction<'_>,
    app_id: &str,
) -> Result<Vec<(i32, String, String, bool, String)>, PlatformError> {
    let rows = tx
        .query(
            "SELECT version, name, checksum, destructive, sql_text \
             FROM hivepost_platform.server_app_migrations WHERE app_id = $1 ORDER BY version ASC",
            &[&app_id],
        )
        .await
        .map_err(|_| migration_err("读取应用迁移历史失败"))?;
    let mut history = Vec::new();
    for (idx, row) in rows.into_iter().enumerate() {
        let version: i32 = row.get(0);
        if version != idx as i32 + 1 {
            return Err(migration_err("应用迁移历史版本不连续"));
        }
        history.push((
            version,
            row.get::<_, String>(1),
            row.get::<_, String>(2),
            row.get::<_, bool>(3),
            row.get::<_, String>(4),
        ));
    }
    Ok(history)
}

fn advisory_key(app_id: &str) -> i64 {
    let digest = Sha256::digest(app_id.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInstallReport {
    pub app_id: String,
    pub from_version: Option<String>,
    pub to_version: String,
    pub schema_name: String,
    pub schema_version: i32,
    pub applied_versions: Vec<i32>,
    pub idempotent: bool,
    pub artifact_sha256: String,
}

/// 使用当前服务端已编入第一方模块注册表执行安装/升级（默认入口）。
pub async fn install_app_package(
    client: &mut Client,
    package: &VerifiedAppPackage,
    confirm_destructive: bool,
) -> Result<AppInstallReport, PlatformError> {
    let runtime = crate::first_party_apps::builtin_registry();
    install_app_package_with_runtime(client, package, confirm_destructive, &runtime).await
}

/// 封装单事务安装/升级并提交（不写包快照；S2-B 兼容入口）。
pub async fn install_app_package_with_runtime(
    client: &mut Client,
    package: &VerifiedAppPackage,
    confirm_destructive: bool,
    runtime: &AppRuntimeRegistry,
) -> Result<AppInstallReport, PlatformError> {
    let tx = client
        .transaction()
        .await
        .map_err(|_| migration_err("无法开启应用安装事务"))?;
    match install_app_package_in_tx(&tx, package, confirm_destructive, runtime, false).await {
        Ok(report) => {
            tx.commit()
                .await
                .map_err(|_| migration_err("提交应用安装失败"))?;
            Ok(report)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

/// 在调用方已开启的事务内执行安装/升级/重装（ADR 0109 §7.1/§7.4）；不提交事务。
pub(crate) async fn install_app_package_in_tx(
    tx: &Transaction<'_>,
    package: &VerifiedAppPackage,
    confirm_destructive: bool,
    runtime: &AppRuntimeRegistry,
    allow_reinstall: bool,
) -> Result<AppInstallReport, PlatformError> {
    let manifest = &package.manifest;
    let schema = app_schema_name(&manifest.id)?;
    let collections: Vec<String> = manifest
        .collections
        .iter()
        .map(|c| c.name.clone())
        .collect();
    // 校验包内迁移来源与清单一致（防调用方绕过包校验构造 VerifiedAppPackage）。
    if package.migrations.len() != manifest.migrations.len() {
        return Err(migration_err("迁移来源与清单数量不一致"));
    }
    for (idx, source) in package.migrations.iter().enumerate() {
        let meta = &manifest.migrations[idx];
        if source.version != meta.version
            || source.name != meta.name
            || source.sha256 != meta.sha256
            || source.destructive != meta.destructive
        {
            return Err(migration_err("迁移来源与清单不一致"));
        }
        if sha256_hex_bytes(source.sql.as_bytes()) != source.sha256 {
            return Err(migration_err("迁移文件摘要校验失败"));
        }
        validate_migration_sql(&source.sql, &schema, &collections)?;
    }
    if manifest.runtime_class != "first-party" {
        return Err(app_err("app.compat", "runtimeClass 仅支持 first-party"));
    }
    // Runtime A：模块必须已编入当前服务端且支持该清单版本；否则不得产生任何
    // 数据库记录或 schema（防止“假安装”）。
    runtime.validate_module(manifest)?;

    tx.batch_execute("SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '30s';")
        .await
        .map_err(|_| migration_err("设置事务超时失败"))?;
    tx.query_one(
        "SELECT pg_advisory_xact_lock($1)",
        &[&advisory_key(&manifest.id)],
    )
    .await
    .map_err(|_| migration_err("获取应用生命周期锁失败"))?;

    let existing = tx
        .query_opt(
            "SELECT version, artifact_sha256, manifest_sha256, schema_version, status \
             FROM hivepost_platform.server_apps WHERE app_id = $1 FOR UPDATE",
            &[&manifest.id],
        )
        .await
        .map_err(|_| migration_err("读取应用安装记录失败"))?;

    let manifest_json = std::str::from_utf8(&package.manifest_raw)
        .map_err(|_| migration_err("清单不是合法 UTF-8"))?
        .to_string();
    let manifest_rows = manifest.migrations.len() as i32;
    let schema_version = manifest_rows;

    let mut reinstalling = false;
    let (from_version, applied_count, mut applied_versions, idempotent) = if let Some(row) =
        existing
    {
        let existing_version: String = row.get(0);
        let existing_artifact: String = row.get(1);
        let existing_manifest: String = row.get(2);
        let existing_schema_version: i32 = row.get(3);
        let existing_status: String = row.get(4);
        if existing_schema_version < 0 {
            return Err(migration_err("应用 schema 版本非法"));
        }
        let ordering = super::manifest::compare_app_versions(&manifest.version, &existing_version)
            .ok_or_else(|| migration_err("应用版本号非法"))?;
        if ordering == Ordering::Less {
            return Err(app_err("app.lifecycle", "应用版本不得降级"));
        }
        if existing_schema_version > manifest_rows {
            return Err(migration_err("应用 schema 版本高于清单声明"));
        }
        let history = load_migration_history(tx, &manifest.id).await?;
        let matched = migration_history_matches_manifest(&history, manifest)?;
        if matched != existing_schema_version as usize {
            return Err(migration_err("应用 schema 版本与迁移历史不一致"));
        }
        // 既有 schema 健康检查（含 RLS/内省），损坏则拒绝自动修复。
        validate_app_schema_introspection(tx, &schema, manifest).await?;
        match ordering {
            Ordering::Less => unreachable!(),
            Ordering::Equal => {
                if existing_artifact != package.artifact_sha256
                    || existing_manifest != package.manifest_sha256
                {
                    return Err(app_err("app.lifecycle", "同版本应用产物不一致"));
                }
                if matched != manifest_rows as usize {
                    return Err(migration_err("同版本应用迁移历史不完整"));
                }
                if existing_status == "uninstalled_retained" {
                    if !allow_reinstall {
                        return Err(app_err(
                            "app.lifecycle",
                            "已卸载保留态应用的重装需走重装入口",
                        ));
                    }
                    reinstalling = true;
                    tx.execute(
                        "UPDATE hivepost_platform.server_apps SET status = 'installed', \
                         uninstalled_at = NULL, disabled_reason = NULL, updated_at = now() \
                         WHERE app_id = $1",
                        &[&manifest.id],
                    )
                    .await
                    .map_err(|_| migration_err("恢复应用安装状态失败"))?;
                }
                return Ok(AppInstallReport {
                    app_id: manifest.id.clone(),
                    from_version: Some(existing_version),
                    to_version: manifest.version.clone(),
                    schema_name: schema,
                    schema_version: manifest_rows,
                    applied_versions: Vec::new(),
                    idempotent: !reinstalling,
                    artifact_sha256: package.artifact_sha256.clone(),
                });
            }
            Ordering::Greater => {
                if existing_status == "uninstalled_retained" {
                    if !allow_reinstall {
                        return Err(app_err(
                            "app.lifecycle",
                            "已卸载保留态应用的升级/重装需走生命周期入口",
                        ));
                    }
                    reinstalling = true;
                } else if !matches!(existing_status.as_str(), "installed" | "disabled") {
                    return Err(app_err("app.lifecycle", "应用当前状态不允许升级"));
                }
                (Some(existing_version), matched, Vec::new(), false)
            }
        }
    } else {
        let schema_exists: bool = tx
            .query_one("SELECT to_regnamespace($1) IS NOT NULL", &[&schema])
            .await
            .map_err(|_| migration_err("检查应用 schema 失败"))?
            .get(0);
        if schema_exists {
            return Err(migration_err("应用 schema 已存在但无安装记录"));
        }
        (None, 0usize, Vec::new(), false)
    };

    let pending = &package.migrations[applied_count..];
    if pending.iter().any(|source| source.destructive) && !confirm_destructive {
        return Err(migration_err("破坏性迁移需要显式确认"));
    }

    if from_version.is_none() {
        tx.batch_execute(&format!("CREATE SCHEMA {}", quote_ident(&schema)))
            .await
            .map_err(|_| migration_err("创建应用 schema 失败"))?;
        tx.execute(
            "INSERT INTO hivepost_platform.server_apps \
             (app_id, name, version, publisher_id, namespace, key_fingerprint, \
              publisher_control_epoch, artifact_sha256, manifest_sha256, manifest_json, \
              signature_json, runtime_class, status, schema_version) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'first-party', 'installed', $12)",
            &[
                &manifest.id,
                &manifest.name,
                &manifest.version,
                &manifest.publisher.id,
                &manifest.publisher.namespace,
                &package.key_fingerprint,
                &(package.publisher_control_epoch as i64),
                &package.artifact_sha256,
                &package.manifest_sha256,
                &manifest_json,
                &package.signature_json,
                &schema_version,
            ],
        )
        .await
        .map_err(|_| migration_err("写入应用安装记录失败"))?;
    }

    // 既有 schema 已通过健康检查；应用待执行迁移。
    for source in pending {
        let started = std::time::Instant::now();
        tx.batch_execute(&source.sql)
            .await
            .map_err(|_| migration_err("应用迁移执行失败"))?;
        let execution_ms = started.elapsed().as_millis() as i64;
        tx.execute(
            "INSERT INTO hivepost_platform.server_app_migrations \
             (app_id, version, name, checksum, destructive, app_version, sql_text, execution_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &manifest.id,
                &(source.version as i32),
                &source.name,
                &source.sha256,
                &source.destructive,
                &manifest.version,
                &source.sql,
                &execution_ms,
            ],
        )
        .await
        .map_err(|_| migration_err("记录应用迁移失败"))?;
        applied_versions.push(source.version as i32);
    }

    // 平台自动创建/刷新应用表 RLS 策略。
    apply_app_rls_policies(tx, &schema, &collections).await?;
    validate_app_schema_introspection(tx, &schema, manifest).await?;

    if let Some(existing_from) = from_version.as_ref() {
        if reinstalling {
            tx.execute(
                "UPDATE hivepost_platform.server_apps SET name = $2, version = $3, \
                 publisher_id = $4, namespace = $5, key_fingerprint = $6, \
                 publisher_control_epoch = $7, artifact_sha256 = $8, manifest_sha256 = $9, \
                 manifest_json = $10, signature_json = $11, runtime_class = 'first-party', \
                 schema_version = $12, status = 'installed', uninstalled_at = NULL, \
                 disabled_reason = NULL, updated_at = now() WHERE app_id = $1",
                &[
                    &manifest.id,
                    &manifest.name,
                    &manifest.version,
                    &manifest.publisher.id,
                    &manifest.publisher.namespace,
                    &package.key_fingerprint,
                    &(package.publisher_control_epoch as i64),
                    &package.artifact_sha256,
                    &package.manifest_sha256,
                    &manifest_json,
                    &package.signature_json,
                    &schema_version,
                ],
            )
            .await
            .map_err(|_| migration_err("更新应用安装记录失败"))?;
        } else {
            tx.execute(
                "UPDATE hivepost_platform.server_apps SET name = $2, version = $3, \
                 publisher_id = $4, namespace = $5, key_fingerprint = $6, \
                 publisher_control_epoch = $7, artifact_sha256 = $8, manifest_sha256 = $9, \
                 manifest_json = $10, signature_json = $11, runtime_class = 'first-party', \
                 schema_version = $12, updated_at = now() WHERE app_id = $1",
                &[
                    &manifest.id,
                    &manifest.name,
                    &manifest.version,
                    &manifest.publisher.id,
                    &manifest.publisher.namespace,
                    &package.key_fingerprint,
                    &(package.publisher_control_epoch as i64),
                    &package.artifact_sha256,
                    &package.manifest_sha256,
                    &manifest_json,
                    &package.signature_json,
                    &schema_version,
                ],
            )
            .await
            .map_err(|_| migration_err("更新应用安装记录失败"))?;
        }
        Ok(AppInstallReport {
            app_id: manifest.id.clone(),
            from_version: existing_from.clone().into(),
            to_version: manifest.version.clone(),
            schema_name: schema,
            schema_version,
            applied_versions,
            idempotent,
            artifact_sha256: package.artifact_sha256.clone(),
        })
    } else {
        Ok(AppInstallReport {
            app_id: manifest.id.clone(),
            from_version: None,
            to_version: manifest.version.clone(),
            schema_name: schema,
            schema_version,
            applied_versions,
            idempotent: false,
            artifact_sha256: package.artifact_sha256.clone(),
        })
    }
}

/// 平台自动为应用集合表创建/刷新 `workspace/maintenance` FORCE RLS 策略（供安装与恢复复用）。
pub async fn apply_app_rls_policies(
    tx: &Transaction<'_>,
    schema: &str,
    collections: &[String],
) -> Result<(), PlatformError> {
    for collection in collections {
        tx.batch_execute(&rls_policy_ddl(schema, collection))
            .await
            .map_err(|_| migration_err("应用表 RLS 策略创建失败"))?;
    }
    Ok(())
}

/// 应用 schema 结构与 RLS 内省校验（供恢复/损坏检测复用；失败 `app.migration`）。
pub async fn validate_app_schema_for_manifest(
    tx: &Transaction<'_>,
    schema: &str,
    manifest: &AppManifest,
) -> Result<(), PlatformError> {
    validate_app_schema_introspection(tx, schema, manifest).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_validator_accepts_reference_shape_and_rejects_danger() {
        let schema = "hivepost_app_demo_catalog";
        let collections = vec!["groups".to_string(), "items".to_string()];
        let ok = r#"
CREATE TABLE hivepost_app_demo_catalog.groups (
    workspace_id TEXT NOT NULL,
    id TEXT NOT NULL CHECK (id ~ '^cat_[0-9a-f]{16}$'),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, lower(name))
);
CREATE INDEX items_cat_idx ON hivepost_app_demo_catalog.groups (workspace_id);
"#;
        assert!(validate_migration_sql(ok, schema, &collections).is_ok());
        for bad in [
            "BEGIN; CREATE TABLE hivepost_app_demo_catalog.groups (workspace_id TEXT NOT NULL); COMMIT;",
            "CREATE TABLE hivepost_platform.x (workspace_id TEXT NOT NULL);",
            "CREATE SEQUENCE hivepost_app_demo_catalog.s;",
            "CREATE VIEW hivepost_app_demo_catalog.v AS SELECT 1;",
            "CREATE FUNCTION hivepost_app_demo_catalog.f() RETURNS int LANGUAGE sql AS 'SELECT 1';",
            "CREATE TABLE hivepost_app_demo_catalog.unknown_table (workspace_id TEXT NOT NULL);",
            "CREATE INDEX CONCURRENTLY x ON hivepost_app_demo_catalog.groups (workspace_id);",
            "VACUUM;",
            "SET ROLE postgres;",
            "CREATE TABLE hivepost_app_demo_catalog.items (workspace_id TEXT NOT NULL, ok SERIAL);",
        ] {
            assert!(
                validate_migration_sql(bad, schema, &collections).is_err(),
                "应拒绝：{bad}"
            );
        }
        let alter = "ALTER TABLE hivepost_app_demo_catalog.items ADD COLUMN priority SMALLINT NOT NULL DEFAULT 0 CHECK (priority BETWEEN 0 AND 5);";
        assert!(validate_migration_sql(alter, schema, &collections).is_ok());
        let fk = "CREATE TABLE hivepost_app_demo_catalog.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, category_id TEXT NOT NULL, PRIMARY KEY (workspace_id, id), FOREIGN KEY (workspace_id, category_id) REFERENCES hivepost_app_demo_catalog.groups (workspace_id, id) ON DELETE RESTRICT);";
        assert!(validate_migration_sql(fk, schema, &collections).is_ok());
        let bad_fk = "CREATE TABLE hivepost_app_demo_catalog.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id), FOREIGN KEY (workspace_id, id) REFERENCES hivepost_platform.workspaces (workspace_id, id));";
        assert!(validate_migration_sql(bad_fk, schema, &collections).is_err());
    }
}
