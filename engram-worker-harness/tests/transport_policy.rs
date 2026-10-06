//! Rust runtime tests must build HTTP clients through local_http_client.
use std::path::Path;

fn check_tree(directory: &Path, sites: &mut Vec<String>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            check_tree(&path, sites);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            // The boundary experiment deliberately builds a pooled comparison
            // client. This file contains the Client construction search strings.
            if matches!(
                path.file_name().unwrap().to_str().unwrap(),
                "idle_boundary.rs" | "transport_policy.rs"
            ) {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (index, line) in text.lines().enumerate() {
                if line.contains("Client::builder()")
                    || line.contains("reqwest::blocking::Client::new()")
                {
                    sites.push(format!("{}:{}:{}", path.display(), index + 1, line.trim()));
                }
            }
        }
    }
}

#[test]
fn local_test_clients_use_the_shared_transport_builder() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sites = Vec::new();
    check_tree(&root.join("src"), &mut sites);
    check_tree(&root.join("tests"), &mut sites);
    check_tree(
        &root.parent().unwrap().join("engram-worker/tests"),
        &mut sites,
    );
    assert_eq!(
        sites.len(),
        1,
        "HTTP clients outside the shared builder: {sites:#?}"
    );
    let source = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let policy = source
        .split("pub fn local_http_client()")
        .nth(1)
        .unwrap()
        .split("fn transport_failure")
        .next()
        .unwrap();
    assert!(
        policy.contains("Client::builder()"),
        "the sole construction must be in the shared builder"
    );
    assert!(policy.contains("CONNECTION") && policy.contains("from_static(\"close\")"));
    assert!(policy.contains("pool_idle_timeout(Duration::from_secs(2))"));
    assert!(policy.contains("pool_max_idle_per_host(0)"));
}
