#![allow(dead_code)]

//! S2-B 测试夹具生成器：仅使用仓库种子发布者注册表/种子密钥（仅测试，非生产信任根）。

use async_trait::async_trait;
use hivepost_core::publish::PublisherKeyFile;
use hivepost_core::publisher::{PublisherRegistry, PublisherSigner};
use hivepost_server::platform::apps::package::{sha256_hex_bytes, sign_app_package};
use hivepost_server::platform::apps::runtime::{
    AppModule, AppRequestContext, AppResponse, AppRuntimeRegistry,
};
use hivepost_server::platform::PlatformError;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct SyntheticModule {
    id: &'static str,
    versions: &'static [&'static str],
}

#[async_trait]
impl AppModule for SyntheticModule {
    fn id(&self) -> &'static str {
        self.id
    }

    fn supported_versions(&self) -> &'static [&'static str] {
        self.versions
    }

    async fn handle_request(
        &self,
        _ctx: AppRequestContext<'_, '_, '_>,
    ) -> Result<AppResponse, PlatformError> {
        Err(PlatformError::new("app.not-found", "synthetic test module"))
    }
}

/// S2-B 测试用合成模块注册表（仅测试夹具 app id，不对应参考应用真实处理器）。
pub fn synthetic_registry() -> AppRuntimeRegistry {
    let mut registry = AppRuntimeRegistry::new();
    for (id, versions) in [
        ("app-ref-catalog", &["1.0.0", "1.1.0"][..]),
        ("app-quota-probe", &["1.0.0"][..]),
        ("app-rollback-probe", &["1.0.0"][..]),
        ("app-missing-ws", &["1.0.0"][..]),
        ("app-bad-fk", &["1.0.0"][..]),
        ("app-danger-probe", &["1.0.0"][..]),
        ("app-destructive-probe", &["1.0.0"][..]),
        ("app-up-retain", &["1.0.0", "1.1.0"][..]),
        ("app-other-iso", &["1.0.0"][..]),
        ("app-sanitize-probe", &["1.0.0"][..]),
    ] {
        registry.register(Arc::new(SyntheticModule { id, versions }));
    }
    registry
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

pub fn seed_registry() -> PublisherRegistry {
    PublisherRegistry::load(
        &repo_root()
            .join("packages")
            .join("core")
            .join("fixtures")
            .join("publisher-registry.json"),
    )
    .expect("load seed registry")
    .expect("seed registry exists")
}

pub fn seed_signer() -> PublisherSigner {
    PublisherKeyFile::from_file(
        &repo_root()
            .join("packages")
            .join("core")
            .join("fixtures")
            .join("seed-publisher-hivepost.json"),
    )
    .expect("load seed key")
    .signer()
    .expect("seed signer")
}

pub fn ref_catalog_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("apps")
        .join("app-ref-catalog")
}

pub fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

pub fn copy_file(src: &Path, dst: &Path) {
    let bytes = fs::read(src).unwrap();
    write_file(dst, &bytes);
}

/// 最小有效包（用于跨应用/危险迁移等测试）；签名密钥仅仓库种子测试钥。
pub fn write_minimal_package(
    dir: &Path,
    app_id: &str,
    collection_names: &[&str],
    migrations: &[(&str, &str, bool)],
) -> Result<(), String> {
    write_minimal_package_version(dir, app_id, "1.0.0", collection_names, migrations)
}

pub fn write_minimal_package_version(
    dir: &Path,
    app_id: &str,
    version: &str,
    collection_names: &[&str],
    migrations: &[(&str, &str, bool)],
) -> Result<(), String> {
    fs::create_dir_all(dir.join("migrations")).map_err(|e| e.to_string())?;
    let mut migration_json = Vec::new();
    for (idx, (name, sql, destructive)) in migrations.iter().enumerate() {
        let version = idx as u32 + 1;
        let file = format!("migrations/{:04}_{}.sql", version, name);
        let path = dir.join(&file);
        fs::write(&path, sql.as_bytes()).map_err(|e| e.to_string())?;
        migration_json.push(json!({
            "version": version,
            "name": name,
            "file": file,
            "sha256": sha256_hex_bytes(sql.as_bytes()),
            "destructive": destructive,
        }));
    }
    let collections: Vec<Value> = collection_names
        .iter()
        .map(|name| {
            json!({
                "name": name,
                "domain": "app-data",
                "containsPersonalData": false,
                "exportable": true,
                "retention": { "policy": "workspace-policy" }
            })
        })
        .collect();
    let manifest = json!({
        "format": "hivepost-app",
        "schema": 1,
        "id": app_id,
        "name": "Test App",
        "version": version,
        "publisher": { "id": "hivepost", "namespace": "hivepost" },
        "platformVersion": ">=0.3.0 <0.5.0",
        "runtimeClass": "first-party",
        "dataDomains": { "appData": true, "vault": false, "publicMedia": false },
        "collections": collections,
        "capabilities": [{
            "id": "db.query",
            "why": "保存并查询本工作区测试数据",
            "scope": "workspace",
            "params": {
                "collections": collection_names,
                "operations": ["list", "get", "insert", "update", "delete", "count"]
            }
        }],
        "roles": [
            { "id": "reader", "name": "只读成员", "baseRole": "viewer", "permissions": ["items.read"] },
            { "id": "owner", "name": "工作区所有者", "baseRole": "owner", "permissions": ["items.read", "items.write"] }
        ],
        "routes": [
            { "method": "GET", "path": "/items", "permission": "items.read" }
        ],
        "publicRoutes": [],
        "entry": { "runtimeModule": app_id, "migrations": "migrations/" },
        "migrations": migration_json,
        "lifecycle": {
            "tenantProvision": true,
            "exportHook": true,
            "deleteHook": true,
            "uninstallRetention": "preserve-until-owner-delete"
        },
        "limits": { "maxRowsPerWorkspace": 50000, "maxRequestBytes": 65536, "maxExportBytes": 4194304 }
    });
    let mut text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    text.push('\n');
    fs::write(dir.join("hivepost-app.json"), text).map_err(|e| e.to_string())?;
    let registry = seed_registry();
    let signer = seed_signer();
    sign_app_package(dir, &signer, &registry, "2026-12-22T00:00:00Z")
        .map_err(|error| format!("sign minimal package: {error}"))?;
    Ok(())
}

/// 修改清单内容后重新用种子测试密钥签名（仅测试夹具）。
pub fn rewrite_manifest_and_resign(
    dir: &Path,
    mutate: impl FnOnce(&mut Value),
) -> Result<(), String> {
    let path = dir.join("hivepost-app.json");
    let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    mutate(&mut value);
    let mut out = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
    out.push('\n');
    fs::write(&path, out).map_err(|e| e.to_string())?;
    let registry = seed_registry();
    let signer = seed_signer();
    sign_app_package(dir, &signer, &registry, "2026-12-22T00:00:00Z")
        .map_err(|error| format!("resign package: {error}"))?;
    Ok(())
}

/// 参考应用 app-ref-catalog v1.0.0 / v1.1.0（迁移 1 按 ADR §5.1，v1.1.0 追加迁移 2/权限/路由）。
pub fn write_ref_catalog_package(dir: &Path, version: &str) -> Result<(), String> {
    let fixture = ref_catalog_root();
    fs::create_dir_all(dir.join("migrations")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("ui")).map_err(|e| e.to_string())?;
    let migration1 = fixture.join("migrations").join("0001_create_catalog.sql");
    let bytes1 = fs::read(&migration1).map_err(|e| e.to_string())?;
    let sha1 = sha256_hex_bytes(&bytes1);
    copy_file(
        &migration1,
        &dir.join("migrations").join("0001_create_catalog.sql"),
    );
    for name in ["index.html", "app.css", "app.js"] {
        copy_file(&fixture.join("ui").join(name), &dir.join("ui").join(name));
    }
    let mut migrations = vec![json!({
        "version": 1,
        "name": "create_catalog",
        "file": "migrations/0001_create_catalog.sql",
        "sha256": sha1,
        "destructive": false
    })];
    let (roles, routes) = match version {
        "1.0.0" => (
            json!([
                { "id": "reader", "name": "只读成员", "baseRole": "viewer", "permissions": ["catalog.read"] },
                { "id": "contributor", "name": "录入成员", "baseRole": "editor", "permissions": ["catalog.read", "catalog.write"] },
                { "id": "manager", "name": "目录管理员", "baseRole": "admin", "permissions": ["catalog.read", "catalog.write", "catalog.delete"] },
                { "id": "owner", "name": "工作区所有者", "baseRole": "owner", "permissions": ["catalog.read", "catalog.write", "catalog.delete"] }
            ]),
            json!([
                { "method": "GET", "path": "/entries", "permission": "catalog.read" },
                { "method": "GET", "path": "/entries/{entryId}", "permission": "catalog.read" },
                { "method": "POST", "path": "/entries", "permission": "catalog.write" },
                { "method": "PATCH", "path": "/entries/{entryId}", "permission": "catalog.write" },
                { "method": "DELETE", "path": "/entries/{entryId}", "permission": "catalog.delete" },
                { "method": "GET", "path": "/categories", "permission": "catalog.read" },
                { "method": "POST", "path": "/categories", "permission": "catalog.write" }
            ]),
        ),
        "1.1.0" => {
            let migration2 = fixture
                .join("migrations")
                .join("0002_add_entry_priority.sql");
            let bytes2 = fs::read(&migration2).map_err(|e| e.to_string())?;
            copy_file(
                &migration2,
                &dir.join("migrations").join("0002_add_entry_priority.sql"),
            );
            migrations.push(json!({
                "version": 2,
                "name": "add_entry_priority",
                "file": "migrations/0002_add_entry_priority.sql",
                "sha256": sha256_hex_bytes(&bytes2),
                "destructive": false
            }));
            (
                json!([
                    { "id": "reader", "name": "只读成员", "baseRole": "viewer", "permissions": ["catalog.read"] },
                    { "id": "contributor", "name": "录入成员", "baseRole": "editor", "permissions": ["catalog.read", "catalog.write", "catalog.prioritize"] },
                    { "id": "manager", "name": "目录管理员", "baseRole": "admin", "permissions": ["catalog.read", "catalog.write", "catalog.delete", "catalog.prioritize"] },
                    { "id": "owner", "name": "工作区所有者", "baseRole": "owner", "permissions": ["catalog.read", "catalog.write", "catalog.delete", "catalog.prioritize"] }
                ]),
                json!([
                    { "method": "GET", "path": "/entries", "permission": "catalog.read" },
                    { "method": "GET", "path": "/entries/{entryId}", "permission": "catalog.read" },
                    { "method": "POST", "path": "/entries", "permission": "catalog.write" },
                    { "method": "PATCH", "path": "/entries/{entryId}", "permission": "catalog.write" },
                    { "method": "PATCH", "path": "/entries/{entryId}/priority", "permission": "catalog.prioritize" },
                    { "method": "DELETE", "path": "/entries/{entryId}", "permission": "catalog.delete" },
                    { "method": "GET", "path": "/categories", "permission": "catalog.read" },
                    { "method": "POST", "path": "/categories", "permission": "catalog.write" }
                ]),
            )
        }
        other => return Err(format!("unknown ref catalog version: {other}")),
    };
    let manifest = json!({
        "format": "hivepost-app",
        "schema": 1,
        "id": "app-ref-catalog",
        "name": "参考目录",
        "version": version,
        "publisher": { "id": "hivepost", "namespace": "hivepost" },
        "platformVersion": ">=0.3.0 <0.5.0",
        "runtimeClass": "first-party",
        "dataDomains": { "appData": true, "vault": false, "publicMedia": false },
        "collections": [
            { "name": "categories", "domain": "app-data", "containsPersonalData": false, "exportable": true, "retention": { "policy": "workspace-policy" } },
            { "name": "entries", "domain": "app-data", "containsPersonalData": true, "exportable": true, "retention": { "policy": "workspace-policy" } }
        ],
        "capabilities": [{
            "id": "db.query",
            "why": "保存并查询本工作区的目录分类与条目",
            "scope": "workspace",
            "params": {
                "collections": ["categories", "entries"],
                "operations": ["list", "get", "insert", "update", "delete", "count"]
            }
        }],
        "roles": roles,
        "routes": routes,
        "publicRoutes": [],
        "entry": { "runtimeModule": "app-ref-catalog", "migrations": "migrations/", "ui": "ui/" },
        "migrations": migrations,
        "lifecycle": {
            "tenantProvision": true,
            "exportHook": true,
            "deleteHook": true,
            "uninstallRetention": "preserve-until-owner-delete"
        },
        "limits": { "maxRowsPerWorkspace": 50000, "maxRequestBytes": 65536, "maxExportBytes": 4194304 }
    });
    let mut text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    text.push('\n');
    fs::write(dir.join("hivepost-app.json"), text).map_err(|e| e.to_string())?;
    let registry = seed_registry();
    let signer = seed_signer();
    sign_app_package(dir, &signer, &registry, "2026-12-22T00:00:00Z")
        .map_err(|error| format!("sign ref catalog: {error}"))?;
    Ok(())
}
