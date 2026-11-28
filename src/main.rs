use pam_tpm_totp::{recovery, store};
use rand::{rngs::OsRng, RngCore};
use std::{
    env, fs,
    io::{self, Read, Write},
};
use zeroize::{Zeroize, Zeroizing};

fn run() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("must run as root".into());
    }
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        return Err(
            "usage: tpm-totp-admin <generate|import|rotate|remove|status|recovery-generate> <username>".into(),
        );
    }
    let command = args[1].as_str();
    let username = &args[2];
    let path = store::path(username).map_err(|e| e.to_string())?;
    match command {
        "generate" | "rotate" | "import" => {
            if command == "generate" && path.exists() {
                return Err("already enrolled; use rotate".into());
            }
            if command == "rotate" && !path.exists() {
                return Err("not enrolled; use generate".into());
            }
            let secret = Zeroizing::new(if command == "import" {
                {
                    let mut input = String::new();
                    io::stdin()
                        .take(256)
                        .read_to_string(&mut input)
                        .map_err(|e| e.to_string())?;
                    let result = store::decode_base32(input.trim());
                    input.zeroize();
                    result?
                }
            } else {
                let mut key = vec![0; 20];
                OsRng.fill_bytes(&mut key);
                key
            });
            if unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1 {
                return Err("secret output requires a terminal".into());
            }
            let blob = store::seal(&secret)?;
            store::write(username, &blob).map_err(|e| e.to_string())?;
            let recovery_code = recovery::generate(username).map_err(|e| e.to_string())?;
            if command != "import" {
                let base32 = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &secret);
                println!("Secret: {base32}");
                println!("otpauth://totp/{}?secret={base32}&issuer=pam-tpm-totp&algorithm=SHA1&digits=6&period=30", username);
            }
            println!("Recovery code: {recovery_code}");
            println!("Shown once only. Save it offline now; it cannot be viewed later and works only once.");
        }
        "recovery-generate" => {
            if !path.exists() {
                return Err("not enrolled".into());
            }
            if unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1 {
                return Err("recovery code output requires a terminal".into());
            }
            let code = recovery::generate(username).map_err(|e| e.to_string())?;
            println!("Recovery code: {code}");
            println!("Shown once only. Save it offline now; it cannot be viewed later and works only once.");
        }
        "remove" => {
            if args.len() != 3 {
                return Err("unexpected argument".into());
            }
            recovery::remove(username).map_err(|e| e.to_string())?;
            store::remove(username).map_err(|e| e.to_string())?;
        }
        "status" => {
            if args.len() != 3 {
                return Err("unexpected argument".into());
            }
            println!(
                "{}",
                if fs::symlink_metadata(path).is_ok() {
                    "enrolled"
                } else {
                    "not enrolled"
                }
            );
        }
        _ => return Err("unknown command".into()),
    }
    io::stdout().flush().map_err(|e| e.to_string())?;
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
