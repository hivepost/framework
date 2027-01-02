//! 应用同意指纹（ADR 0109 §6.1）：`hivepost-app-consent/v1` + JCS 规范化载荷的 SHA-256。
//!
//! 同意载荷包含应用 id、数据域、能力（含参数）、角色权限与路由声明；不含版本号与
//! 迁移清单，避免纯数据迁移升级无条件要求重新同意。

use super::super::PlatformError;
use super::manifest::{app_err, AppManifest};
use hivepost_core::digest::{canonicalize, sha256_hex};
use serde_json::{json, Value};

pub const APP_CONSENT_DOMAIN: &str = "hivepost-app-consent/v1";

/// 构造同意指纹载荷（键名稳定，交给 JCS 规范化）。
pub fn app_consent_payload(manifest: &AppManifest) -> Result<Value, PlatformError> {
    let capabilities: Vec<Value> = manifest
        .capabilities
        .iter()
        .map(|capability| {
            let mut object = serde_json::Map::new();
            object.insert("id".to_string(), json!(capability.id));
            object.insert("scope".to_string(), json!(capability.scope));
            if let Some(params) = capability.params.as_ref() {
                object.insert(
                    "params".to_string(),
                    json!({
                        "collections": params.collections,
                        "operations": params.operations,
                    }),
                );
            }
            Value::Object(object)
        })
        .collect();
    let roles: Vec<Value> = manifest
        .roles
        .iter()
        .map(|role| {
            json!({
                "id": role.id,
                "baseRole": role.base_role,
                "permissions": role.permissions,
            })
        })
        .collect();
    let routes: Vec<Value> = manifest
        .routes
        .iter()
        .map(|route| {
            json!({
                "method": route.method,
                "path": route.path,
                "permission": route.permission,
            })
        })
        .collect();
    Ok(json!({
        "appId": manifest.id,
        "dataDomains": {
            "appData": manifest.data_domains.app_data,
            "vault": manifest.data_domains.vault,
            "publicMedia": manifest.data_domains.public_media,
        },
        "capabilities": capabilities,
        "roles": roles,
        "routes": routes,
    }))
}

/// 计算同意指纹：`SHA-256("hivepost-app-consent/v1\n" + JCS(payload))`。
pub fn compute_app_consent_sha256(manifest: &AppManifest) -> Result<String, PlatformError> {
    let payload = app_consent_payload(manifest)?;
    let canonical =
        canonicalize(&payload).map_err(|_| app_err("app.install-invalid", "同意载荷规范化失败"))?;
    Ok(sha256_hex(
        format!("{APP_CONSENT_DOMAIN}\n{canonical}").as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_fingerprint_is_deterministic_and_changes_with_roles_or_routes() {
        let base = br#"{
          "format":"hivepost-app","schema":1,"id":"app-demo-one","name":"Demo",
          "version":"1.0.0","publisher":{"id":"hivepost","namespace":"hivepost"},
          "platformVersion":">=0.3.0 <0.6.0","runtimeClass":"first-party",
          "dataDomains":{"appData":true,"vault":false,"publicMedia":false},
          "collections":[{"name":"items","domain":"app-data","containsPersonalData":false,"exportable":true,"retention":{"policy":"workspace-policy"}}],
          "capabilities":[{"id":"db.query","why":"demo","scope":"workspace","params":{"collections":["items"],"operations":["list"]}}],
          "roles":[{"id":"reader","name":"Reader","baseRole":"viewer","permissions":["items.read"]}],
          "routes":[{"method":"GET","path":"/items","permission":"items.read"}],"publicRoutes":[],
          "entry":{"runtimeModule":"app-demo-one","migrations":"migrations/"},
          "migrations":[{"version":1,"name":"init","file":"migrations/0001_init.sql","sha256":"0000000000000000000000000000000000000000000000000000000000000000","destructive":false}],
          "lifecycle":{"tenantProvision":false,"exportHook":true,"deleteHook":true,"uninstallRetention":"preserve-until-owner-delete"},
          "limits":{"maxRowsPerWorkspace":100,"maxRequestBytes":4096,"maxExportBytes":65536}
        }"#;
        let manifest = super::super::manifest::parse_app_manifest(base).unwrap();
        let first = compute_app_consent_sha256(&manifest).unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(first, compute_app_consent_sha256(&manifest).unwrap());

        let mut changed_value: Value = serde_json::from_slice(base).unwrap();
        changed_value["roles"][0]["permissions"] = json!(["items.read", "items.write"]);
        let changed = super::super::manifest::parse_app_manifest(
            &serde_json::to_vec(&changed_value).unwrap(),
        )
        .unwrap();
        assert_ne!(first, compute_app_consent_sha256(&changed).unwrap());

        let mut renamed = manifest.clone();
        renamed.version = "1.1.0".to_string();
        assert_eq!(first, compute_app_consent_sha256(&renamed).unwrap());
    }
}
