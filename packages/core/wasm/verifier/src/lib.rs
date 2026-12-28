//! HivePost 引擎插件示例：校验样品标签、调用宿主 sha256 能力、返回结果。

wit_bindgen::generate!({
    path: "../../wit",
    world: "engine-plugin",
});

struct VerifierPlugin;

export!(VerifierPlugin);

const MAX_VERIFY_BYTES: usize = 64 * 1024;

impl Guest for VerifierPlugin {
    fn run(label: String, payload: Vec<u8>) -> (u32, String, bool) {
        let tag = host::config("tag").unwrap_or_else(|| "default".to_string());
        host::log(
            "info",
            &format!(
                "verifier: label={label}, bytes={}, config.tag={tag}",
                payload.len()
            ),
        );
        let digest = host::sha256(&payload);
        let verified = !payload.is_empty() && payload.len() <= MAX_VERIFY_BYTES;
        (payload.len() as u32, digest, verified)
    }
}
