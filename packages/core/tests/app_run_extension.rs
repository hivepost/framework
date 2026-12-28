mod support;

use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use hivepost_core::app_run::{AppRunExtension, AppRunRequest, AppRunSession};
use hivepost_core::js_runtime::HostReadHook;
use hivepost_core::kernel::Kernel;
use hivepost_core::KernelError;
use serde_json::{json, Value};
use tempfile::tempdir;

fn write_bridge_plugin(sources: &Path) {
    let root = sources.join("bridge-demo");
    fs::create_dir_all(root.join("app")).unwrap();
    fs::write(
        root.join("plugin.json"),
        r#"{
          "schema": 1,
          "id": "bridge-demo",
          "name": "扩展点演示插件",
          "version": "0.1.0",
          "runs": "local",
          "hostVersion": ">=0.1",
          "needs": { "js-runtime": "required" },
          "data": { "where": "local-vault", "operator": null },
          "permissions": [
            { "id": "read-local", "why": "演示扩展读桥" }
          ],
          "requires": [],
          "keeps": [],
          "main": "app/index.js"
        }"#,
    )
    .unwrap();
    fs::write(
        root.join("app/index.js"),
        r#"function run(input) {
  const raw = host.readContext('rec-1', 'demo');
  const res = JSON.parse(raw);
  return { ok: res.ok === true, content: res.content || null };
}"#,
    )
    .unwrap();
}

fn setup_kernel(tmp: &tempfile::TempDir, sources: &Path) -> Kernel {
    let mut kernel = Kernel::new(
        tmp.path().join("data"),
        sources.to_path_buf(),
        support::desktop_profile(),
    )
    .unwrap();
    kernel.vault_initialize("ext-pass").unwrap();
    kernel.install("bridge-demo").unwrap();
    kernel.grant("bridge-demo", "read-local").unwrap();
    kernel.enable("bridge-demo").unwrap();
    kernel
}

#[test]
fn uninjected_app_run_bridge_fails_closed() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_bridge_plugin(&sources);
    let mut kernel = setup_kernel(&tmp, &sources);
    let err = kernel
        .extension_run_app_with_bridge("bridge-demo", "{}", &json!({}), None, "local", "ext-pass")
        .unwrap_err();
    assert_eq!(err.code(), Some("domain.service-unavailable"));
    assert!(kernel
        .state()
        .unwrap()
        .facts
        .iter()
        .all(|fact| fact.kind != "app.ran"));
}

struct FakeExtension {
    seen: Arc<Mutex<Vec<String>>>,
}

struct FakeSession {
    seen: Arc<Mutex<Vec<String>>>,
    reader: Rc<HostReadHook>,
}

impl AppRunExtension for FakeExtension {
    fn begin_app_run(
        &self,
        _kernel: &Kernel,
        request: AppRunRequest<'_>,
    ) -> Result<Box<dyn AppRunSession>, KernelError> {
        self.seen.lock().unwrap().push(format!(
            "begin:{}:{}:{}:{}",
            request.plugin_id,
            request.user_id,
            request.run_id,
            request.host_ops.contains(&"read-bridge")
        ));
        let seen = Arc::clone(&self.seen);
        let reader: Rc<HostReadHook> = Rc::new(move |record_id: String, purpose: String| {
            seen.lock()
                .unwrap()
                .push(format!("read:{record_id}:{purpose}"));
            json!({ "ok": true, "content": "from-fake-extension" }).to_string()
        });
        Ok(Box::new(FakeSession {
            seen: Arc::clone(&self.seen),
            reader,
        }))
    }
}

impl AppRunSession for FakeSession {
    fn reader(&self) -> Option<Rc<HostReadHook>> {
        Some(Rc::clone(&self.reader))
    }

    fn audit(&self, kernel: &mut Kernel) -> Result<(), KernelError> {
        self.seen.lock().unwrap().push("audit".to_string());
        kernel
            .extension_append_fact("test.bridge.audit", "host", json!({ "ok": true }))
            .map(|_| ())
    }

    fn fact_fields(&self) -> Option<Value> {
        Some(json!({
            "contextBridge": true,
            "contextRunId": "fake-run",
            "contextReadCount": 1,
            "fakeField": "yes",
        }))
    }
}

#[test]
fn injected_app_run_extension_is_invoked_across_contract() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_bridge_plugin(&sources);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut kernel = setup_kernel(&tmp, &sources).with_app_run_extension(Arc::new(FakeExtension {
        seen: Arc::clone(&seen),
    }));
    let result = kernel
        .extension_run_app_with_bridge("bridge-demo", "{}", &json!({}), None, "local", "ext-pass")
        .unwrap();
    assert_eq!(result.output["ok"], true);
    assert_eq!(result.output["content"], "from-fake-extension");

    let seen = seen.lock().unwrap().clone();
    let first = seen.first().cloned().unwrap_or_default();
    assert!(first.starts_with("begin:bridge-demo:local:app-"), "{first}");
    assert!(first.ends_with(":true"), "{first}");
    assert_eq!(seen.get(1).map(String::as_str), Some("read:rec-1:demo"));
    assert_eq!(seen.last().map(String::as_str), Some("audit"));

    let state = kernel.state().unwrap();
    let audit = state
        .facts
        .iter()
        .find(|fact| fact.kind == "test.bridge.audit")
        .expect("audit fact written through kernel extension access");
    assert_eq!(audit.payload["ok"], true);
    let app_run = state
        .facts
        .iter()
        .rev()
        .find(|fact| fact.kind == "app.ran")
        .expect("app.ran fact");
    assert_eq!(app_run.payload["fakeField"], "yes");
    assert_eq!(app_run.payload["contextBridge"], true);
    assert!(app_run.payload.get("output").is_none());
    assert!(app_run.payload.get("hostLogs").is_none());
}
