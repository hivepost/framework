use crate::error::KernelError;
use crate::manifest::is_valid_plugin_id;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const LAYOUT_SCHEMA: u32 = 1;
pub const DESKTOP_FORM: &str = "desktop";
pub const LAYOUT_FORMS: &[&str] = &[
    "web-pc",
    "web-tablet",
    "web-h5",
    "desktop",
    "mobile",
    "mini-program",
];
/// 桌面参考宿主第一版提供的前台组件；布局数据只能引用这份宿主目录里的组件。
pub const DESKTOP_COMPONENTS: &[&str] = &[
    "stack",
    "row",
    "heading",
    "text",
    "plugin-panel",
    "plugin-run",
];
pub const MAX_LAYOUT_BYTES: usize = 64 * 1024;
pub const MAX_LAYOUT_NODES: usize = 200;
pub const MAX_LAYOUT_DEPTH: usize = 16;
pub const MAX_TEXT_LEN: usize = 2000;

fn props_is_empty(props: &BTreeMap<String, Value>) -> bool {
    props.is_empty()
}

fn children_is_empty(children: &[LayoutNode]) -> bool {
    children.is_empty()
}

/// 布局节点：只是数据（组件类型 + 受限属性 + 子节点），不含脚本、URL 或任意逻辑。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LayoutNode {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "props_is_empty")]
    pub props: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "children_is_empty")]
    pub children: Vec<LayoutNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    pub schema: u32,
    pub id: String,
    pub name: String,
    pub form: String,
    pub root: LayoutNode,
}

impl Layout {
    pub fn from_json_str(raw: &str) -> Result<Self, KernelError> {
        if raw.len() > MAX_LAYOUT_BYTES {
            return Err(KernelError::Validation(format!(
                "布局数据过大（最多 {MAX_LAYOUT_BYTES} 字节）"
            )));
        }
        let layout: Self = serde_json::from_str(raw)
            .map_err(|e| KernelError::Validation(format!("布局不是合法 JSON 或含未知字段：{e}")))?;
        layout.validate().map_err(KernelError::Validation)?;
        Ok(layout)
    }

    /// 结构校验（schema/形态/组件目录/属性白名单/嵌套与大小限制），不依赖某台宿主的具体组件清单。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != LAYOUT_SCHEMA {
            return Err(format!(
                "布局 schema 只支持 {LAYOUT_SCHEMA}，收到 {}",
                self.schema
            ));
        }
        if !is_valid_plugin_id(&self.id) {
            return Err("布局 id 只能是小写字母、数字、连字符，1–64 字符".into());
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 80 {
            return Err("布局 name 不能为空（最多 80 字符）".into());
        }
        if !LAYOUT_FORMS.contains(&self.form.as_str()) {
            return Err(format!("布局 form 不在允许取值内：{}", self.form));
        }
        let mut count = 0usize;
        validate_node(&self.root, 0, &mut count)?;
        Ok(())
    }

    /// 宿主组件校验：每个组件类型都必须是该宿主提供的前台组件。
    pub fn validate_against_host(&self, components: &BTreeSet<String>) -> Result<(), String> {
        self.validate()?;
        let mut referenced = BTreeSet::new();
        collect_kinds(&self.root, &mut referenced);
        for kind in referenced {
            if !components.contains(&kind) {
                return Err(format!("宿主未提供布局组件：{kind}"));
            }
        }
        Ok(())
    }

    /// 布局引用的全部组件 kind（去重集合）。
    pub fn referenced_kinds(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        collect_kinds(&self.root, &mut set);
        set.into_iter().collect()
    }

    pub fn referenced_plugins(&self) -> Vec<String> {
        let mut out = Vec::new();
        collect_plugins(&self.root, &mut out);
        out
    }
}

/// 宿主扩展组件：`namespace-suffix` 形态的小写连字符命名（具体是否可用由宿主组件清单校验）。
pub fn is_extension_component(kind: &str) -> bool {
    kind.len() <= 48
        && kind.contains('-')
        && kind
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn validate_node(node: &LayoutNode, depth: usize, count: &mut usize) -> Result<(), String> {
    if depth > MAX_LAYOUT_DEPTH {
        return Err(format!("布局嵌套超过上限（最多 {MAX_LAYOUT_DEPTH} 层）"));
    }
    *count += 1;
    if *count > MAX_LAYOUT_NODES {
        return Err(format!("布局节点超过上限（最多 {MAX_LAYOUT_NODES} 个）"));
    }
    if !DESKTOP_COMPONENTS.contains(&node.kind.as_str()) && !is_extension_component(&node.kind) {
        return Err(format!("未知布局组件：{}", node.kind));
    }
    validate_props(node)?;
    match node.kind.as_str() {
        "stack" | "row" => {
            for child in &node.children {
                validate_node(child, depth + 1, count)?;
            }
        }
        _ => {
            if !node.children.is_empty() {
                return Err(format!("组件 {} 不能包含子节点", node.kind));
            }
        }
    }
    Ok(())
}

fn ensure_keys(node: &LayoutNode, allowed: &[&str]) -> Result<(), String> {
    for key in node.props.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("组件 {} 不允许属性 {}", node.kind, key));
        }
    }
    for value in node.props.values() {
        if value.is_object() || value.is_array() || value.is_null() {
            return Err(format!("组件 {} 的属性只能是字符串或数字", node.kind));
        }
    }
    Ok(())
}

fn req_str<'a>(node: &'a LayoutNode, key: &str, max_len: usize) -> Result<&'a str, String> {
    let value = node
        .props
        .get(key)
        .ok_or_else(|| format!("组件 {} 缺少属性 {}", node.kind, key))?;
    let text = value
        .as_str()
        .ok_or_else(|| format!("组件 {}.{} 必须是字符串", node.kind, key))?;
    if text.chars().count() > max_len {
        return Err(format!(
            "组件 {}.{} 过长（最多 {max_len} 字符）",
            node.kind, key
        ));
    }
    Ok(text)
}

fn opt_str<'a>(node: &'a LayoutNode, key: &str, max_len: usize) -> Result<Option<&'a str>, String> {
    match node.props.get(key) {
        None => Ok(None),
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| format!("组件 {}.{} 必须是字符串", node.kind, key))?;
            if text.chars().count() > max_len {
                return Err(format!(
                    "组件 {}.{} 过长（最多 {max_len} 字符）",
                    node.kind, key
                ));
            }
            Ok(Some(text))
        }
    }
}

fn validate_props(node: &LayoutNode) -> Result<(), String> {
    match node.kind.as_str() {
        "stack" | "row" => {
            ensure_keys(node, &["gap"])?;
            if let Some(gap) = opt_str(node, "gap", 8)? {
                if !["sm", "md", "lg"].contains(&gap) {
                    return Err(format!("组件 {}.gap 只能是 sm / md / lg", node.kind));
                }
            }
        }
        "heading" => {
            ensure_keys(node, &["text", "level"])?;
            let text = req_str(node, "text", 500)?;
            if text.trim().is_empty() {
                return Err("heading.text 不能为空".into());
            }
            if let Some(level) = node.props.get("level") {
                let number = level
                    .as_u64()
                    .ok_or_else(|| "heading.level 必须是整数".to_string())?;
                if !(1..=3).contains(&number) {
                    return Err("heading.level 只能是 1 / 2 / 3".into());
                }
            }
        }
        "text" => {
            ensure_keys(node, &["text", "tone"])?;
            req_str(node, "text", MAX_TEXT_LEN)?;
            if let Some(tone) = opt_str(node, "tone", 16)? {
                if !["default", "muted", "strong"].contains(&tone) {
                    return Err("text.tone 只能是 default / muted / strong".into());
                }
            }
        }
        "plugin-panel" => {
            ensure_keys(node, &["pluginId", "title"])?;
            let plugin_id = req_str(node, "pluginId", 64)?;
            if !is_valid_plugin_id(plugin_id) {
                return Err(format!("plugin-panel.pluginId 非法：{plugin_id}"));
            }
            opt_str(node, "title", 120)?;
        }
        "plugin-run" => {
            ensure_keys(
                node,
                &["pluginId", "kind", "title", "label", "input", "button"],
            )?;
            let plugin_id = req_str(node, "pluginId", 64)?;
            if !is_valid_plugin_id(plugin_id) {
                return Err(format!("plugin-run.pluginId 非法：{plugin_id}"));
            }
            let kind = req_str(node, "kind", 16)?;
            if !["app", "engine"].contains(&kind) {
                return Err("plugin-run.kind 只能是 app 或 engine".into());
            }
            opt_str(node, "title", 120)?;
            opt_str(node, "label", 80)?;
            opt_str(node, "input", MAX_TEXT_LEN)?;
            opt_str(node, "button", 40)?;
        }
        _ if is_extension_component(&node.kind) => {
            ensure_keys(node, &["title"])?;
            opt_str(node, "title", 120)?;
        }
        _ => {}
    }
    Ok(())
}

fn collect_kinds(node: &LayoutNode, out: &mut BTreeSet<String>) {
    out.insert(node.kind.clone());
    for child in &node.children {
        collect_kinds(child, out);
    }
}

fn collect_plugins(node: &LayoutNode, out: &mut Vec<String>) {
    if matches!(node.kind.as_str(), "plugin-panel" | "plugin-run") {
        if let Some(id) = node.props.get("pluginId").and_then(Value::as_str) {
            if !out.iter().any(|existing| existing == id) {
                out.push(id.to_string());
            }
        }
    }
    for child in &node.children {
        collect_plugins(child, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Layout {
        Layout {
            schema: 1,
            id: "desktop-main".into(),
            name: "桌面主布局".into(),
            form: "desktop".into(),
            root: LayoutNode {
                kind: "stack".into(),
                props: BTreeMap::from([("gap".into(), Value::String("md".into()))]),
                children: vec![
                    LayoutNode {
                        kind: "heading".into(),
                        props: BTreeMap::from([("text".into(), Value::String("标题".into()))]),
                        children: vec![],
                    },
                    LayoutNode {
                        kind: "plugin-panel".into(),
                        props: BTreeMap::from([("pluginId".into(), Value::String("notes".into()))]),
                        children: vec![],
                    },
                ],
            },
        }
    }

    #[test]
    fn valid_layout_passes_and_lists_plugins() {
        let layout = sample();
        layout.validate().unwrap();
        assert_eq!(layout.referenced_plugins(), vec!["notes"]);
        let host: BTreeSet<String> = DESKTOP_COMPONENTS.iter().map(|s| s.to_string()).collect();
        layout.validate_against_host(&host).unwrap();
    }

    #[test]
    fn rejects_unknown_component_and_prop_and_code_like_fields() {
        let mut layout = sample();
        layout.root.children[0].kind = "script".into();
        assert!(layout.validate().unwrap_err().contains("未知布局组件"));

        let mut layout = sample();
        layout.root.children[1]
            .props
            .insert("onclick".into(), Value::String("alert(1)".into()));
        assert!(layout.validate().unwrap_err().contains("不允许属性"));

        let raw = r#"{
          "schema": 1, "id": "x", "name": "x", "form": "desktop",
          "root": { "type": "text", "props": { "text": "hi" } },
          "script": "alert(1)"
        }"#;
        assert!(Layout::from_json_str(raw)
            .unwrap_err()
            .to_string()
            .contains("未知字段"));
    }

    #[test]
    fn rejects_bad_form_and_host_missing_component() {
        let mut layout = sample();
        layout.form = "watch".into();
        assert!(layout.validate().unwrap_err().contains("form"));

        let layout = sample();
        let mut host: BTreeSet<String> = DESKTOP_COMPONENTS.iter().map(|s| s.to_string()).collect();
        host.remove("plugin-panel");
        assert!(layout
            .validate_against_host(&host)
            .unwrap_err()
            .contains("plugin-panel"));
    }

    #[test]
    fn plugin_run_props_are_checked() {
        let mut layout = sample();
        layout.root.children.push(LayoutNode {
            kind: "plugin-run".into(),
            props: BTreeMap::from([
                ("pluginId".into(), Value::String("notes".into())),
                ("kind".into(), Value::String("shell".into())),
            ]),
            children: vec![],
        });
        assert!(layout.validate().unwrap_err().contains("kind"));
    }
}
