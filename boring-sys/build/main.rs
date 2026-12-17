use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crate::config::Config;

mod config;

fn get_apple_arch(config: &Config) -> &'static str {
    match config.target.split('-').next().unwrap_or_default() {
        "aarch64" => "arm64",
        "arm64e" => "arm64e",
        "x86_64" => "x86_64",
        _ => panic!("unsupported Apple target architecture: {}", config.target),
    }
}

fn get_apple_sdk_name(config: &Config) -> &'static str {
    let apple_env = if config.target_env.is_empty() {
        config.target_abi.as_str()
    } else {
        config.target_env.as_str()
    };
    match (&*config.target_os, get_apple_arch(config), apple_env) {
        ("macos", _, "") => "macosx",
        ("ios", _, "sim") => "iphonesimulator",
        ("ios", "arm64" | "arm64e", "") => "iphoneos",
        ("tvos", _, "sim") => "appletvsimulator",
        ("tvos", "arm64" | "arm64e", "") => "appletvos",
        _ => panic!("cannot determine Apple SDK for {}", config.target),
    }
}

fn msvc_lib_subdir(config: &Config) -> Option<&'static str> {
    if config.target.ends_with("-msvc") {
        let debug_env_var = config
            .env
            .debug
            .as_ref()
            .expect("DEBUG variable not defined in env");
        let deb_info = match debug_env_var.to_str() {
            Some("false") => false,
            Some("true") => true,
            _ => panic!("Unknown DEBUG={debug_env_var:?} env var."),
        };

        let opt_env_var = config
            .env
            .opt_level
            .as_ref()
            .expect("OPT_LEVEL variable not defined in env");
        match opt_env_var.to_str() {
            Some("0") => Some("Debug"),
            Some("1" | "2" | "3") if deb_info => Some("RelWithDebInfo"),
            Some("1" | "2" | "3") => Some("Release"),
            Some("s" | "z") => Some("MinSizeRel"),
            _ => panic!("Unknown OPT_LEVEL={opt_env_var:?} env var."),
        }
    } else {
        None
    }
}

fn pick_best_android_ndk_toolchain(toolchains_dir: &Path) -> io::Result<OsString> {
    let toolchains = fs::read_dir(toolchains_dir)?.collect::<Result<Vec<_>, _>>()?;
    for known_toolchain in ["linux-x86_64", "darwin-x86_64", "windows-x86_64"] {
        if let Some(toolchain) = toolchains
            .iter()
            .find(|entry| entry.file_name() == known_toolchain)
        {
            return Ok(toolchain.file_name());
        }
    }
    if let Some(toolchain) = toolchains
        .into_iter()
        .find(|entry| entry.file_type().map(|ty| ty.is_dir()).unwrap_or(false))
    {
        return Ok(toolchain.file_name());
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no subdirectories at given path",
    ))
}

fn get_extra_clang_args_for_bindgen(config: &Config) -> Vec<String> {
    let mut params = Vec::new();

    match &*config.target_os {
        "ios" | "macos" | "tvos" => {
            let sdk = get_apple_sdk_name(config);
            match Command::new("xcrun")
                .args(["--show-sdk-path", "--sdk", sdk])
                .output()
            {
                Ok(output) if output.status.success() => {
                    let sysroot = std::str::from_utf8(&output.stdout).expect("xcrun output");
                    params.push("-isysroot".to_string());
                    params.push(sysroot.trim_end().to_string());
                }
                Ok(output) => println!("cargo:warning=xcrun failed with {}", output.status),
                Err(e) => println!("cargo:warning={e}"),
            }
        }
        "android" => {
            let mut android_sysroot = config
                .env
                .android_ndk_home
                .clone()
                .expect("Please set ANDROID_NDK_HOME for Android build");
            android_sysroot.extend(["toolchains", "llvm", "prebuilt"]);

            match pick_best_android_ndk_toolchain(&android_sysroot) {
                Ok(toolchain) => {
                    android_sysroot.push(toolchain);
                    android_sysroot.push("sysroot");
                    params.push("--sysroot".to_string());
                    params.push(android_sysroot.into_os_string().into_string().unwrap());
                }
                Err(e) => println!(
                    "cargo:warning=failed to find prebuilt Android NDK toolchain for bindgen: {e}"
                ),
            }
        }
        _ => {}
    }

    params
}

fn get_cpp_runtime_lib(config: &Config) -> Option<String> {
    if let Some(ref cpp_lib) = config.env.cpp_runtime_lib {
        return cpp_lib.clone().into_string().ok();
    }

    match &*config.target_os {
        "macos" | "ios" | "tvos" | "freebsd" | "openbsd" | "android" => Some("c++".into()),
        _ if config.unix || config.target_env == "gnu" => Some("stdc++".into()),
        _ => None,
    }
}

fn bssl_dir(config: &Config) -> Result<&Path, &'static str> {
    if let Some(path) = &config.env.path {
        if !path.exists() {
            println!("cargo:warning=built path doesn't exist: {}", path.display());
        }
        Ok(path)
    } else {
        config.env.bssl_dir.as_deref().ok_or("DEP_BORING_BSSL_DIR")
    }
}

fn emit_link_directives(config: &Config) -> Result<(), &'static str> {
    let bssl_dir = bssl_dir(config)?;
    let msvc_lib_subdir = msvc_lib_subdir(config);
    let subdirs = if config.features.fips && config.env.path.is_some() {
        &["lib"][..]
    } else {
        &["lib", "crypto", "ssl", ""][..]
    };

    for subdir in subdirs {
        let dir = bssl_dir.join(subdir);
        let dir = msvc_lib_subdir
            .map(|s| dir.join(s))
            .filter(|d| d.exists())
            .unwrap_or(dir);
        println!("cargo:rustc-link-search=native={}", dir.display());
    }

    if let Some(cpp_lib) = get_cpp_runtime_lib(config) {
        println!("cargo:rustc-link-lib={cpp_lib}");
    }
    println!("cargo:rustc-link-lib=static=crypto");
    println!("cargo:rustc-link-lib=static=ssl");

    if config.target_os == "windows" {
        println!("cargo:rustc-link-lib=advapi32");
    }
    Ok(())
}

fn check_include_path(path: PathBuf) -> Result<PathBuf, String> {
    if path.join("openssl").join("x509v3.h").exists() {
        Ok(path)
    } else {
        Err(format!(
            "Include path {} {}",
            path.display(),
            if !path.exists() {
                "does not exist"
            } else {
                "does not have expected openssl/x509v3.h"
            }
        ))
    }
}

fn get_include_path(config: &Config) -> Result<PathBuf, String> {
    if let Some(path) = &config.env.include_path {
        return check_include_path(path.to_owned());
    }

    if let Some(path) = &config.env.path {
        return check_include_path(path.join("include"));
    }

    if let Some(path) = &config.env.provider_include_path {
        return check_include_path(path.to_owned());
    }

    let source_path = config
        .env
        .source_path
        .as_ref()
        .ok_or_else(|| "No BoringSSL include path was provided".to_owned())?;
    check_include_path(source_path.join("include"))
        .or_else(|_| check_include_path(source_path.join("src").join("include")))
}

fn generate_bindings(config: &Config) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let include_path = get_include_path(config)?;
    let target_rust_version = bindgen::RustTarget::stable(77, 0)
        .map_err(|e| format!("bindgen does not recognize target rust version: {e}"))?;

    let mut builder = bindgen::Builder::default()
        .rust_target(target_rust_version)
        .derive_copy(true)
        .derive_debug(true)
        .derive_default(true)
        .derive_eq(false)
        .derive_partialeq(false)
        .default_enum_style(bindgen::EnumVariation::NewType {
            is_bitfield: false,
            is_global: false,
        })
        .default_macro_constant_type(bindgen::MacroTypeVariation::Signed)
        .generate_comments(true)
        .fit_macro_constants(false)
        .size_t_is_usize(true)
        .layout_tests(config.env.debug.is_some())
        .merge_extern_blocks(true)
        .prepend_enum_name(true)
        .allowlist_file(r".*[/\\]include[/\\]openssl[/\\].*")
        .opaque_type("FILE")
        .clang_args(get_extra_clang_args_for_bindgen(config))
        .clang_arg("-I")
        .clang_arg(include_path.display().to_string());

    if let Some(sysroot) = &config.env.sysroot {
        builder = builder
            .clang_arg("--sysroot")
            .clang_arg(sysroot.display().to_string());

        let target_include_dir = sysroot.join(format!(
            "usr/include/{}-{}-{}",
            config.target_arch, config.target_os, config.target_env
        ));
        if target_include_dir.is_dir() {
            builder = builder
                .clang_arg("-I")
                .clang_arg(target_include_dir.display().to_string());
        }
    }

    let must_have_headers = [
        "aes.h",
        "asn1_mac.h",
        "asn1t.h",
        "blake2.h",
        "blowfish.h",
        "cast.h",
        "chacha.h",
        "cmac.h",
        "cpu.h",
        "curve25519.h",
        "des.h",
        "dtls1.h",
        "err.h",
        "hkdf.h",
        "hpke.h",
        "ossl_typ.h",
        "pkcs12.h",
        "poly1305.h",
        "x509v3.h",
    ];
    let headers = [
        "hmac.h",
        "hrss.h",
        "md4.h",
        "md5.h",
        "mldsa.h",
        "mlkem.h",
        "obj_mac.h",
        "objects.h",
        "opensslv.h",
        "rand.h",
        "rc4.h",
        "ripemd.h",
        "sha.h",
        "siphash.h",
        "slhdsa.h",
        "srtp.h",
        "trust_token.h",
    ];
    for (i, header) in must_have_headers.into_iter().chain(headers).enumerate() {
        let header_path = include_path.join("openssl").join(header);
        if header_path.exists() {
            builder = builder.header(header_path.to_str().unwrap());
        } else {
            let err = format!(
                "'openssl/{header}' is missing from '{}'. The include path may be incorrect or contain an outdated version of OpenSSL/BoringSSL",
                include_path.display()
            );
            if i < must_have_headers.len() {
                return Err(err.into());
            }
            println!("cargo::warning={err}");
        }
    }

    if config.target_os == "windows" {
        let header = if config.target_env == "gnu" {
            "#include <_timeval.h>"
        } else {
            "#include <winsock2.h>"
        };
        builder = builder
            .header_contents("boring_sys_windows.h", header)
            .allowlist_type("^timeval$");
    }

    let bindings = builder.generate()?;
    let mut source_code = Vec::new();
    bindings
        .write(Box::new(&mut source_code))
        .map_err(|e| format!("Couldn't serialize bindings: {e}"))?;
    ensure_err_lib_enum_is_named(&mut source_code);
    let bindings_path = config.out_dir.join("bindings.rs");
    fs::write(&bindings_path, source_code).map_err(|e| {
        format!(
            "Couldn't write bindings to {}: {e}",
            bindings_path.display()
        )
    })?;
    Ok(bindings_path)
}

fn install_artifacts(
    config: &Config,
    install_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let install_dir = match install_dir.canonicalize() {
        Ok(dir) if dir.read_dir().is_ok_and(|mut d| d.next().is_none()) => dir,
        dir => {
            let path = dir.as_deref().unwrap_or(install_dir).display();
            return Err(format!("{path} must be an empty dir").into());
        }
    };
    let bssl_build_dir = bssl_dir(config)?;
    let lib_dir = install_dir.join("lib");
    fs::create_dir(&lib_dir)?;

    for lib in ["libcrypto.a", "libssl.a", "bcm.o"] {
        if !config.features.fips && lib == "bcm.o" {
            continue;
        }
        fs::copy(bssl_build_dir.join(lib), lib_dir.join(lib))?;
    }
    fs_extra::dir::copy(get_include_path(config)?, &install_dir, &Default::default())?;
    eprintln!(
        "installed BoringSSL artifacts into {}",
        install_dir.display()
    );
    Ok(())
}

fn ensure_err_lib_enum_is_named(source_code: &mut Vec<u8>) {
    let src = String::from_utf8_lossy(source_code);
    let enum_type = src
        .split_once("ERR_LIB_SSL:")
        .and_then(|(_, def)| Some(def.split_once('=')?.0))
        .unwrap_or("_bindgen_ty_1");

    source_code.extend_from_slice(
        format!("\n/// Newtype for [`ERR_LIB_SSL`] constants\npub use {enum_type} as ErrLib;\n")
            .as_bytes(),
    );
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    let uses_precompiled_library = config.env.path.is_some() || config.env.no_link;
    let patches_required = (config.features.rpk
        || config.features.underscore_wildcards
        || config.features.relax_cert_validation)
        && !config.env.assume_patched;
    if uses_precompiled_library && patches_required {
        println!("cargo:warning=precompiled BoringSSL was provided, so patches will be ignored");
    }
    if uses_precompiled_library && config.env.export_to_install_dir.is_some() {
        return Err("`BORING_BSSL{{,_FIPS_}}INSTALL_DIR` cannot be used together with a precompiled or externally linked library".into());
    }
    if !config.provider_linked && !config.env.docs_rs && !config.env.no_link {
        emit_link_directives(&config)?;
    }
    generate_bindings(&config).map_err(|e| format!("could not generate bindings: {e}"))?;
    if let Some(install_dir) = &config.env.export_to_install_dir {
        install_artifacts(&config, install_dir)
            .map_err(|e| format!("install artifacts failed: {e}"))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("boring-sys failed: {e}");
            println!(
                "cargo::error={}",
                e.to_string().trim_ascii().replace('\n', "\ncargo::error=")
            );
            ExitCode::FAILURE
        }
    }
}
