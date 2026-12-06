use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = manifest_dir.join("assets").join("app.rc");
    let res_obj = out_dir.join("ferrumterm_res.o");

    if !rc_path.exists() {
        return;
    }

    // Embed application icon directly into FerrumTerm.exe via MinGW windres
    let status = Command::new("windres")
        .args([
            "-I",
            manifest_dir.join("assets").to_str().unwrap_or("assets"),
            "-i",
            rc_path.to_str().unwrap_or("assets/app.rc"),
            "-o",
            res_obj.to_str().unwrap_or("ferrumterm_res.o"),
            "-O",
            "coff",
        ])
        .status();

    if let Ok(s) = status {
        if s.success() {
            println!("cargo:rustc-link-arg={}", res_obj.display());
        }
    }
}
