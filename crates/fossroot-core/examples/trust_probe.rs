//! TEMPORARY CI probe: which in-process state makes a spawned
//! `security remove-trusted-cert -d` need an interactive authorization?
//! Usage: trust_probe <mode> <cert.cer>
//!   spawn     - spawn only (Rust Command, piped output)
//!   inherit   - spawn only, stdio inherited
//!   trustread - read admin trust settings in-process first
//!   keychain  - open System keychain and enumerate certificates first

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mode, cert) = (args[1].as_str(), &args[2]);
    #[cfg(target_os = "macos")]
    {
        use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
        use security_framework::os::macos::keychain::SecKeychain;
        use security_framework::trust_settings::{Domain, TrustSettings};
        match mode {
            "trustread" => {
                let n = TrustSettings::new(Domain::Admin).iter().map(|i| i.count());
                eprintln!("admin trust entries: {n:?}");
            }
            "keychain" => {
                let kc = SecKeychain::open("/Library/Keychains/System.keychain").unwrap();
                let mut o = ItemSearchOptions::new();
                o.keychains(std::slice::from_ref(&kc));
                o.class(ItemClass::certificate());
                o.load_refs(true);
                o.limit(Limit::All);
                eprintln!("keychain items: {:?}", o.search().map(|r| r.len()));
            }
            _ => {}
        }
    }
    let mut cmd = std::process::Command::new("/usr/bin/security");
    cmd.args(["remove-trusted-cert", "-d"]).arg(cert);
    let status = if mode == "inherit" {
        cmd.status().map(|s| s.code())
    } else {
        cmd.stdin(std::process::Stdio::null())
            .output()
            .map(|o| o.status.code())
    };
    eprintln!("security exit: {status:?}");
}
