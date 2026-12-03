//! Makes sure the embedded UI folder exists, so a fresh clone builds before `npm run build`.
fn main() {
    let dist = std::path::Path::new("web/dist");
    if !dist.join("index.html").exists() {
        std::fs::create_dir_all(dist).expect("create web/dist");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><title>Bytewharf</title><p>Web UI not built. Run <code>npm ci &amp;&amp; npm run build</code> in web/, then rebuild.</p>\n",
        )
        .expect("write placeholder index.html");
    }
    println!("cargo:rerun-if-changed=web/dist");
}
