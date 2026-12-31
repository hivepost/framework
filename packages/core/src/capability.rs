//! 模型无关能力面（ADR 0073 / P1-C）：
//! - 只读发现：汇总已安装插件清单里声明的动作（`actions[]`）及当前可用性、信任与验收结论；
//! - 受控调用：每次调用都先登记为待确认（不在请求时执行），由宿主机用户批准后才可执行；
//! - 执行绑定：目前只支持绑定本机 JS 应用入口 `app`，宿主以
//!   `{"action":"<动作 id>","input":<已校验输入>}` 调用插件的 `run(input)`；
//! - 事实审计：`capability.requested` / `capability.approved` / `capability.denied` /
//!   `capability.executed` / `capability.failed` 只记元信息、输入/输出摘要与字节数，不记正文；
//! - 不绑定任何模型厂商；MCP 适配器（`mcp.rs`）与 HTTP / napi / 控制台复用同一套内核方法。

use crate::action::ActionSource;
use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// 单次能力调用输入上限（UTF-8 JSON 字节）。
pub const MAX_CAPABILITY_INPUT_BYTES: usize = 64 * 1024;
/// JSON Schema 子集校验的最大嵌套深度。
pub const MAX_SCHEMA_DEPTH: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityCaller {
    pub user_id: String,
    pub client: String,
    #[serde(default = "default_source")]
    pub source: ActionSource,
}

fn default_source() -> ActionSource {
    ActionSource::Model
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityInvocationStatus {
    PendingConfirmation,
    Approved,
    Denied,
    Executed,
    Failed,
}

impl CapabilityInvocationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingConfirmation => "pending_confirmation",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Executed => "executed",
            Self::Failed => "failed",
        }
    }
}

/// 能力调用记录（按事实日志投影）：不保存输入/输出正文，只保存摘要与字节数。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityInvocationView {
    pub invocation_id: String,
    pub status: CapabilityInvocationStatus,
    pub plugin_id: String,
    pub action_id: String,
    pub title: String,
    pub purpose: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    pub side_effect: String,
    pub requires_confirmation: bool,
    pub caller: CapabilityCaller,
    pub source_untrusted: bool,
    pub input_sha256: String,
    pub input_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executed_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<u64>,
}

/// 能力目录里的单项动作：声明字段 + 当前可用性与信任信息。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityActionView {
    pub plugin_id: String,
    pub plugin_name: String,
    pub plugin_version: String,
    pub action_id: String,
    pub title: String,
    pub purpose: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    pub side_effect: String,
    pub confirm: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_entry: Option<String>,
    pub executable: bool,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    pub requires_permissions: Vec<String>,
    pub missing_permissions: Vec<String>,
    pub denied_permissions: Vec<String>,
    pub requires_confirmation: bool,
    pub input: Value,
    pub output: Value,
    pub source_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub signature_status: String,
    pub conclusion: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityCatalogView {
    pub standard_version: String,
    pub actions: Vec<CapabilityActionView>,
}

/// 事件订阅目录里的单项：声明字段 + 当前可用性/权限/信任信息。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityEventView {
    pub plugin_id: String,
    pub plugin_name: String,
    pub plugin_version: String,
    pub subscription_id: String,
    pub event: String,
    /// 事件来源：`host`（宿主白名单）或 `plugin`（插件自定义事件）。
    pub event_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher_plugin_id: Option<String>,
    pub title: String,
    pub purpose: String,
    pub action_id: String,
    pub executable: bool,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    pub requires_permissions: Vec<String>,
    pub missing_permissions: Vec<String>,
    pub denied_permissions: Vec<String>,
    pub source_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub signature_status: String,
    pub conclusion: String,
}

/// 插件自定义事件发布目录里的单项：声明字段 + 当前可用性/权限/信任信息。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityPluginEventView {
    pub plugin_id: String,
    pub plugin_name: String,
    pub plugin_version: String,
    pub event_id: String,
    pub event: String,
    pub title: String,
    pub purpose: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    pub requires_permissions: Vec<String>,
    pub missing_permissions: Vec<String>,
    pub denied_permissions: Vec<String>,
    pub source_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub signature_status: String,
    pub conclusion: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityEventCatalogView {
    pub standard_version: String,
    pub published_events: Vec<CapabilityPluginEventView>,
    pub subscriptions: Vec<CapabilityEventView>,
}

/// 一次由插件动作经宿主注入点发起、已通过内核校验的插件自定义事件发布。
/// 载荷正文只留在进程内供宿主事件总线发布，序列化输出只暴露摘要与字节数。
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PublishedPluginEvent {
    pub plugin_id: String,
    pub event_id: String,
    pub event: String,
    pub title: String,
    #[serde(skip)]
    pub payload: Value,
    pub payload_sha256: String,
    pub payload_bytes: u64,
}

/// 插件自定义事件载荷上限（UTF-8 JSON 字节），与清单声明一起约束发布面。
pub const MAX_PLUGIN_EVENT_PAYLOAD_BYTES: usize = 8 * 1024;

/// 一次事件投递的结果（只记元信息与输出摘要，不保存输出正文）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDeliveryOutcome {
    pub plugin_id: String,
    pub subscription_id: String,
    pub action_id: String,
    pub event: String,
    /// `ok` | `failed`
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<u64>,
    pub duration_ms: u64,
}

/// 内核能力调用请求（HTTP / napi / MCP 在入口构造调用者，内核不信任入口提供的 userId）。
#[derive(Debug, Clone)]
pub struct CapabilityInvocationRequest {
    pub plugin_id: String,
    pub action_id: String,
    pub input: Value,
    pub caller: CapabilityCaller,
    pub reason: Option<String>,
    pub ttl_ms: Option<u64>,
}

/// 能力调用详情：待确认 / 已批准时含输入（来自本地载荷文件），已执行时含输出（来自本地结果文件）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityInvocationDetail {
    pub invocation: CapabilityInvocationView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityExecutionResult {
    pub invocation: CapabilityInvocationView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub published_events: Vec<PublishedPluginEvent>,
}

pub fn parse_caller_source(raw: Option<&str>) -> Result<ActionSource, KernelError> {
    match raw
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_ascii_lowercase())
        .as_deref()
    {
        None => Ok(ActionSource::Model),
        Some("user") => Ok(ActionSource::User),
        Some("plugin") => Ok(ActionSource::Plugin),
        Some("model") => Ok(ActionSource::Model),
        Some("web") => Ok(ActionSource::Web),
        Some(other) => Err(KernelError::coded(
            "capability.shape",
            format!("未知调用来源：{other}（只能是 user / plugin / model / web）"),
        )),
    }
}

/// 校验能力动作输入：只支持 JSON Schema 的一个明确子集（ADR 0073），
/// 覆盖 `type` / `enum` / `required` / `properties` / `additionalProperties` /
/// `items` / `minLength` / `maxLength` / `minimum` / `maximum` / `minItems` / `maxItems`。
pub fn validate_input(schema: &Value, value: &Value) -> Result<(), String> {
    validate_schema_at(schema, value, "$", 0)
}

fn validate_schema_at(
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!("{path}: 嵌套超过 {MAX_SCHEMA_DEPTH} 层"));
    }
    let Some(schema_obj) = schema.as_object() else {
        return Err(format!("{path}: schema 不是对象"));
    };

    if let Some(type_spec) = schema_obj.get("type") {
        let allowed: Vec<&str> = match type_spec {
            Value::String(kind) => vec![kind.as_str()],
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect::<Vec<_>>(),
            _ => return Err(format!("{path}: schema.type 必须是字符串或字符串数组")),
        };
        if !allowed.is_empty() && !allowed.iter().any(|kind| value_matches_type(value, kind)) {
            return Err(format!(
                "{path}: 期望类型 {}，实际为 {}",
                allowed.join(" / "),
                json_type_name(value)
            ));
        }
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_values.iter().any(|item| item == value) {
            return Err(format!("{path}: 取值不在 enum 允许列表内"));
        }
    }

    match value {
        Value::String(text) => {
            let chars = text.chars().count() as u64;
            if let Some(min) = schema_obj.get("minLength").and_then(Value::as_u64) {
                if chars < min {
                    return Err(format!("{path}: 字符串长度 {chars} 小于 minLength {min}"));
                }
            }
            if let Some(max) = schema_obj.get("maxLength").and_then(Value::as_u64) {
                if chars > max {
                    return Err(format!("{path}: 字符串长度 {chars} 超过 maxLength {max}"));
                }
            }
        }
        Value::Number(number) => {
            if let Some(actual) = number.as_f64() {
                if let Some(min) = schema_obj.get("minimum").and_then(Value::as_f64) {
                    if actual < min {
                        return Err(format!("{path}: 数值 {actual} 小于 minimum {min}"));
                    }
                }
                if let Some(max) = schema_obj.get("maximum").and_then(Value::as_f64) {
                    if actual > max {
                        return Err(format!("{path}: 数值 {actual} 超过 maximum {max}"));
                    }
                }
            }
        }
        Value::Array(items) => {
            let len = items.len() as u64;
            if let Some(min) = schema_obj.get("minItems").and_then(Value::as_u64) {
                if len < min {
                    return Err(format!("{path}: 数组长度 {len} 小于 minItems {min}"));
                }
            }
            if let Some(max) = schema_obj.get("maxItems").and_then(Value::as_u64) {
                if len > max {
                    return Err(format!("{path}: 数组长度 {len} 超过 maxItems {max}"));
                }
            }
            if let Some(item_schema) = schema_obj.get("items") {
                if item_schema.is_object() {
                    for (index, item) in items.iter().enumerate() {
                        validate_schema_at(
                            item_schema,
                            item,
                            &format!("{path}[{index}]"),
                            depth + 1,
                        )?;
                    }
                }
            }
        }
        Value::Object(map) => {
            if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
                for key in required.iter().filter_map(Value::as_str) {
                    if !map.contains_key(key) {
                        return Err(format!("{path}: 缺少必填字段 {key}"));
                    }
                }
            }
            let properties = schema_obj.get("properties").and_then(Value::as_object);
            if let Some(props) = properties {
                for (key, item) in map {
                    if let Some(prop_schema) = props.get(key) {
                        validate_schema_at(prop_schema, item, &format!("{path}.{key}"), depth + 1)?;
                    }
                }
            }
            let additional = schema_obj.get("additionalProperties");
            let declared = properties.cloned().unwrap_or_default();
            for (key, item) in map {
                if declared.contains_key(key) {
                    continue;
                }
                match additional {
                    Some(Value::Bool(false)) => {
                        return Err(format!("{path}: 不允许未声明字段 {key}"));
                    }
                    Some(Value::Object(_)) => {
                        if let Some(extra_schema) = additional {
                            validate_schema_at(
                                extra_schema,
                                item,
                                &format!("{path}.{key}"),
                                depth + 1,
                            )?;
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) => {
            if number.is_i64() || number.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn value_matches_type(value: &Value, kind: &str) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => match value {
            Value::Number(number) => {
                number.is_i64()
                    || number.is_u64()
                    || number.as_f64().map(|v| v.fract() == 0.0).unwrap_or(false)
            }
            _ => false,
        },
        _ => false,
    }
}

/// 规范化后的动作输入（缺省 null 视为 `{}`），并检查字节上限。
pub fn normalize_input(raw: Value) -> Result<(Value, Vec<u8>), KernelError> {
    let input = if raw.is_null() { json!({}) } else { raw };
    let bytes = serde_json::to_vec(&input).map_err(KernelError::from)?;
    if bytes.len() > MAX_CAPABILITY_INPUT_BYTES {
        return Err(KernelError::coded(
            "capability.input-too-large",
            format!(
                "能力调用输入 {} 字节，超过上限 {} 字节（{} KiB）",
                bytes.len(),
                MAX_CAPABILITY_INPUT_BYTES,
                MAX_CAPABILITY_INPUT_BYTES / 1024
            ),
        ));
    }
    Ok((input, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_subset_validates_types_required_and_bounds() {
        let schema = json!({
            "type": "object",
            "required": ["text"],
            "additionalProperties": false,
            "properties": {
                "text": { "type": "string", "minLength": 1, "maxLength": 8 },
                "count": { "type": "integer", "minimum": 1, "maximum": 5 },
                "mode": { "type": "string", "enum": ["a", "b"] },
                "tags": { "type": "array", "items": { "type": "string" }, "maxItems": 2 }
            }
        });
        assert!(validate_input(&schema, &json!({ "text": "ok" })).is_ok());
        assert!(validate_input(
            &schema,
            &json!({ "text": "ok", "count": 3, "mode": "a", "tags": ["x"] })
        )
        .is_ok());
        assert!(validate_input(&schema, &json!({}))
            .unwrap_err()
            .contains("缺少必填字段 text"));
        assert!(validate_input(&schema, &json!({ "text": "" }))
            .unwrap_err()
            .contains("minLength"));
        assert!(
            validate_input(&schema, &json!({ "text": "ok", "count": 1.5 }))
                .unwrap_err()
                .contains("integer")
        );
        assert!(
            validate_input(&schema, &json!({ "text": "ok", "count": 9 }))
                .unwrap_err()
                .contains("maximum")
        );
        assert!(
            validate_input(&schema, &json!({ "text": "ok", "mode": "c" }))
                .unwrap_err()
                .contains("enum")
        );
        assert!(
            validate_input(&schema, &json!({ "text": "ok", "tags": ["a", 1] }))
                .unwrap_err()
                .contains("期望类型 string")
        );
        assert!(
            validate_input(&schema, &json!({ "text": "ok", "extra": 1 }))
                .unwrap_err()
                .contains("未声明字段 extra")
        );
        assert!(validate_input(&json!({ "type": "object" }), &json!([]))
            .unwrap_err()
            .contains("期望类型 object"));
    }
}
