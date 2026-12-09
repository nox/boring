#![cfg(all(windows, target_env = "gnu"))]

use boring::ssl::{SslContext, SslMethod};
use boring::stack::Stack;
use boring::x509::{X509StoreContext, X509};
use std::env;
use std::fs;
use std::path::Path;
use std::process;

#[test]
fn default_paths_read_runtime_environment() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let certificate_file = env::temp_dir().join(format!("boring-root-ca-{}-é.pem", process::id()));
    fs::copy(manifest_dir.join("test/root-ca.pem"), &certificate_file).unwrap();
    env::set_var("SSL_CERT_FILE", &certificate_file);
    env::set_var("SSL_CERT_DIR", manifest_dir.join("test/no-such-cert-dir"));

    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    let result = context.set_default_verify_paths();
    fs::remove_file(certificate_file).unwrap();
    result.unwrap();
    let context = context.build();

    let certificate = X509::from_pem(include_bytes!("../test/root-ca.pem")).unwrap();
    let chain = Stack::new().unwrap();
    let mut store_context = X509StoreContext::new().unwrap();
    // The fixture is valid on December 15, 2025.
    assert!(store_context
        .init(
            context.cert_store(),
            &certificate,
            &chain,
            |store_context| {
                store_context.verify_param_mut().set_time(1_765_756_800);
                store_context.verify_cert()
            }
        )
        .unwrap());
}
