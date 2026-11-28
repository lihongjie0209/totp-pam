pub mod recovery;
pub mod store;
pub mod totp;

use std::{
    ffi::{CStr, CString},
    os::raw::{c_char, c_int, c_void},
    panic::AssertUnwindSafe,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_AUTHINFO_UNAVAIL: c_int = 9;
const PAM_CONV_ERR: c_int = 19;
const PAM_SERVICE: c_int = 1;
const PAM_TTY: c_int = 3;
const PAM_RHOST: c_int = 4;
const PAM_CONV: c_int = 5;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
#[repr(C)]
struct PamMessage {
    style: c_int,
    msg: *const c_char,
}
#[repr(C)]
struct PamResponse {
    response: *mut c_char,
    retcode: c_int,
}
#[repr(C)]
struct PamConv {
    callback: Option<
        unsafe extern "C" fn(
            c_int,
            *const *const PamMessage,
            *mut *mut PamResponse,
            *mut c_void,
        ) -> c_int,
    >,
    appdata: *mut c_void,
}
#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_user(pamh: *mut c_void, user: *mut *const c_char, prompt: *const c_char) -> c_int;
    fn pam_get_item(pamh: *mut c_void, item_type: c_int, item: *mut *const c_void) -> c_int;
}
fn is_local_vt(tty: &str) -> bool {
    let suffix = tty
        .strip_prefix("/dev/tty")
        .or_else(|| tty.strip_prefix("tty"));
    suffix
        .and_then(|s| {
            if s.is_empty() || s.starts_with('0') || !s.bytes().all(|c| c.is_ascii_digit()) {
                None
            } else {
                s.parse::<u8>().ok()
            }
        })
        .is_some_and(|n| (1..=63).contains(&n))
}

fn local_recovery_allowed(service: &str, tty: &str, rhost: &str, enabled: bool) -> bool {
    enabled && service == "login" && rhost.is_empty() && is_local_vt(tty)
}

fn module_flag(argc: c_int, argv: *const *const c_char, flag: &str) -> bool {
    if argc <= 0 || argv.is_null() {
        return false;
    }
    (0..argc as usize).any(|i| {
        let arg = unsafe { *argv.add(i) };
        !arg.is_null() && unsafe { CStr::from_ptr(arg) }.to_bytes() == flag.as_bytes()
    })
}

fn pam_item<'a>(pamh: *mut c_void, item_type: c_int) -> Option<&'a str> {
    let mut item = std::ptr::null();
    if unsafe { pam_get_item(pamh, item_type, &mut item) } != PAM_SUCCESS || item.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(item.cast::<c_char>()) }
        .to_str()
        .ok()
}

fn prompt_code(pamh: *mut c_void, label: &str) -> Result<String, c_int> {
    let mut item = std::ptr::null();
    if unsafe { pam_get_item(pamh, PAM_CONV, &mut item) } != PAM_SUCCESS || item.is_null() {
        return Err(PAM_CONV_ERR);
    }
    let conv = unsafe { &*(item as *const PamConv) };
    let Some(callback) = conv.callback else {
        return Err(PAM_CONV_ERR);
    };
    let prompt = CString::new(label).map_err(|_| PAM_CONV_ERR)?;
    let msg = PamMessage {
        style: PAM_PROMPT_ECHO_OFF,
        msg: prompt.as_ptr(),
    };
    let messages = [&msg as *const PamMessage];
    let mut response: *mut PamResponse = std::ptr::null_mut();
    let rc = unsafe { callback(1, messages.as_ptr(), &mut response, conv.appdata) };
    if rc != PAM_SUCCESS || response.is_null() {
        return Err(PAM_CONV_ERR);
    }
    let value = unsafe { (*response).response };
    let code = if value.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(value) }
            .to_str()
            .ok()
            .map(str::to_owned)
    };
    unsafe {
        if !value.is_null() {
            let n = libc::strlen(value);
            for i in 0..n {
                std::ptr::write_volatile(value.add(i), 0);
            }
            libc::free(value.cast());
        }
        libc::free(response.cast());
    }
    code.ok_or(PAM_CONV_ERR)
}
fn load_secret(username: &str) -> Result<Zeroizing<Vec<u8>>, c_int> {
    let blob = store::read(username).map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
    store::unseal(&blob)
        .map(Zeroizing::new)
        .map_err(|_| PAM_AUTHINFO_UNAVAIL)
}
fn authenticate(pamh: *mut c_void, argc: c_int, argv: *const *const c_char) -> c_int {
    if pamh.is_null() {
        return PAM_AUTH_ERR;
    }
    let mut user = std::ptr::null();
    if unsafe { pam_get_user(pamh, &mut user, std::ptr::null()) } != PAM_SUCCESS || user.is_null() {
        return PAM_AUTH_ERR;
    }
    let username = match unsafe { CStr::from_ptr(user) }.to_str() {
        Ok(v) => v,
        Err(_) => return PAM_AUTH_ERR,
    };
    let recovery_context = local_recovery_allowed(
        pam_item(pamh, PAM_SERVICE).unwrap_or(""),
        pam_item(pamh, PAM_TTY).unwrap_or(""),
        pam_item(pamh, PAM_RHOST).unwrap_or(""),
        module_flag(argc, argv, "local_recovery_codes"),
    );
    let secret = if recovery_context {
        None
    } else {
        match load_secret(username) {
            Ok(v) => Some(v),
            Err(rc) => return rc,
        }
    };
    let label = if recovery_context {
        "TOTP or recovery code: "
    } else {
        "TOTP code: "
    };
    let code = match prompt_code(pamh, label) {
        Ok(v) => Zeroizing::new(v),
        Err(rc) => return rc,
    };
    if recovery_context && code.len() == 26 {
        return match recovery::verify_and_consume(username, &code) {
            Ok(true) => PAM_SUCCESS,
            Ok(false) => PAM_AUTH_ERR,
            Err(_) => PAM_AUTHINFO_UNAVAIL,
        };
    }
    let secret = match secret {
        Some(v) => v,
        None => match load_secret(username) {
            Ok(v) => v,
            Err(rc) => return rc,
        },
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|v| v.as_secs());
    if now.is_some_and(|now| totp::verify(&secret, &code, now)) {
        PAM_SUCCESS
    } else {
        PAM_AUTH_ERR
    }
}
#[no_mangle]
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut c_void,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    std::panic::catch_unwind(AssertUnwindSafe(|| authenticate(pamh, argc, argv)))
        .unwrap_or(PAM_AUTH_ERR)
}
#[no_mangle]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn local_console_is_the_only_recovery_context() {
        assert!(local_recovery_allowed("login", "/dev/tty1", "", true));
        for (service, tty, rhost, enabled) in [
            ("sshd", "/dev/tty1", "", true),
            ("sudo", "/dev/tty1", "", true),
            ("login", "/dev/pts/0", "", true),
            ("login", "/dev/tty1", "192.0.2.1", true),
            ("login", "/dev/tty1", "", false),
        ] {
            assert!(!local_recovery_allowed(service, tty, rhost, enabled));
        }
    }
}
