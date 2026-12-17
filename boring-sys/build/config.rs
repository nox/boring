use std::env;
use std::ffi::OsString;
use std::path::PathBuf;

pub(crate) struct Config {
    pub(crate) out_dir: PathBuf,
    pub(crate) target: String,
    pub(crate) target_arch: String,
    pub(crate) target_os: String,
    pub(crate) unix: bool,
    pub(crate) target_env: String,
    pub(crate) target_abi: String,
    pub(crate) features: Features,
    pub(crate) provider_linked: bool,
    pub(crate) env: Env,
}

pub(crate) struct Features {
    pub(crate) fips: bool,
    pub(crate) rpk: bool,
    pub(crate) underscore_wildcards: bool,
    pub(crate) relax_cert_validation: bool,
}

pub(crate) struct Env {
    pub(crate) path: Option<PathBuf>,
    pub(crate) include_path: Option<PathBuf>,
    pub(crate) source_path: Option<PathBuf>,
    pub(crate) assume_patched: bool,
    pub(crate) provider_include_path: Option<PathBuf>,
    pub(crate) bssl_dir: Option<PathBuf>,
    pub(crate) sysroot: Option<PathBuf>,
    pub(crate) debug: Option<OsString>,
    pub(crate) opt_level: Option<OsString>,
    pub(crate) android_ndk_home: Option<PathBuf>,
    pub(crate) cpp_runtime_lib: Option<OsString>,
    pub(crate) no_link: bool,
    pub(crate) docs_rs: bool,
    pub(crate) export_to_install_dir: Option<PathBuf>,
}

impl Config {
    pub(crate) fn from_env() -> Result<Self, &'static str> {
        let out_dir = env::var_os("OUT_DIR").ok_or("OUT_DIR")?.into();
        let host = env::var("HOST").unwrap();
        let target = env::var("TARGET").unwrap();
        let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
        let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();
        let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap();
        let target_abi = env::var("CARGO_CFG_TARGET_ABI").unwrap_or_default();
        let unix = env::var("CARGO_CFG_UNIX").is_ok();
        let is_fips = env::var_os("CARGO_FEATURE_FIPS").is_some();

        // DEP_BORING_VERSION_MAJOR
        println!(
            "cargo:major={}",
            env::var("CARGO_PKG_VERSION_MAJOR").unwrap_or_default()
        );

        Ok(Self {
            out_dir,
            env: Env::from_env(&host, &target, is_fips),
            target,
            target_arch,
            target_os,
            unix,
            target_env,
            target_abi,
            features: Features {
                fips: is_fips,
                rpk: env::var_os("CARGO_FEATURE_RPK").is_some(),
                underscore_wildcards: env::var_os("CARGO_FEATURE_UNDERSCORE_WILDCARDS").is_some(),
                relax_cert_validation: env::var_os("CARGO_FEATURE_RELAX_CERT_VALIDATION").is_some(),
            },
            provider_linked: env::var("DEP_BORING_LINKED").as_deref() == Ok("true"),
        })
    }
}

impl Env {
    fn from_env(host: &str, target: &str, is_fips: bool) -> Self {
        let var_prefix = if host == target { "HOST" } else { "TARGET" };
        let target_with_underscores = target.replace('-', "_");

        let target_var = |name: &str| {
            [
                format!("{name}_{target}"),
                format!("{name}_{target_with_underscores}"),
                format!("{var_prefix}_{name}"),
                name.to_owned(),
            ]
            .into_iter()
            .find_map(|name| var(&name))
        };

        let boringssl_var = |name: &str| {
            const PREFIX: &str = "BORING_BSSL_";
            const FIPS_PREFIX: &str = "BORING_BSSL_FIPS_";

            assert!(name.starts_with(PREFIX));
            if is_fips {
                target_var(&name.replace(PREFIX, FIPS_PREFIX))
            } else {
                target_var(name)
            }
        };

        Self {
            path: boringssl_var("BORING_BSSL_PATH").map(Into::into),
            include_path: boringssl_var("BORING_BSSL_INCLUDE_PATH").map(Into::into),
            source_path: boringssl_var("BORING_BSSL_SOURCE_PATH").map(Into::into),
            assume_patched: boringssl_var("BORING_BSSL_ASSUME_PATCHED")
                .is_some_and(|v| !v.is_empty()),
            provider_include_path: env::var_os("DEP_BORING_INCLUDE_PATH").map(Into::into),
            bssl_dir: env::var_os("DEP_BORING_BSSL_DIR").map(Into::into),
            sysroot: boringssl_var("BORING_BSSL_SYSROOT").map(Into::into),
            debug: target_var("DEBUG"),
            opt_level: target_var("OPT_LEVEL"),
            android_ndk_home: target_var("ANDROID_NDK_HOME").map(Into::into),
            cpp_runtime_lib: target_var("BORING_BSSL_RUST_CPPLIB"),
            no_link: boringssl_var("BORING_BSSL_NO_LINK").is_some_and(|v| !v.is_empty()),
            docs_rs: var("DOCS_RS").is_some(),
            export_to_install_dir: boringssl_var("BORING_BSSL_INSTALL_DIR").map(Into::into),
        }
    }
}

fn var(name: &str) -> Option<OsString> {
    println!("cargo:rerun-if-env-changed={name}");
    env::var_os(name)
}
