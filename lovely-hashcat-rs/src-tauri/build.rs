use std::{fs, path::Path};

fn main() {
    let assets = Path::new("../../assets");
    for (name, destination) in [
        ("lovelycat-toolbar.png", "../frontend/brand-icon.png"),
        ("lovelycat.ico", "icons/icon.ico"),
    ] {
        let source = assets.join(name);
        if source.is_file() {
            println!("cargo:rerun-if-changed={}", source.display());
            let contents = fs::read(&source).expect("read Lovelycat asset");
            if fs::read(destination).ok().as_ref() != Some(&contents) {
                fs::create_dir_all(Path::new(destination).parent().unwrap())
                    .expect("create asset directory");
                fs::write(destination, contents).expect("prepare Lovelycat build asset");
            }
        }
    }

    let extractor = "res/7z2hashcat/7z2hashcat64-2.0.exe";
    println!("cargo:rerun-if-changed={extractor}");
    println!("cargo:rustc-check-cfg=cfg(bundled_7z_extractor)");
    if std::path::Path::new(extractor).is_file() {
        println!("cargo:rustc-cfg=bundled_7z_extractor");
    }
    tauri_build::build();
}
