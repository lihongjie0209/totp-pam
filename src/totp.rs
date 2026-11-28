use hmac::{Hmac, Mac};
use sha1::Sha1;

pub fn code(secret: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 15) as usize;
    let value = u32::from_be_bytes(digest[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    value % 1_000_000
}

pub fn verify(secret: &[u8], input: &str, unix_seconds: u64) -> bool {
    if input.len() != 6 || !input.bytes().all(|c| c.is_ascii_digit()) || secret.is_empty() {
        return false;
    }
    let step = unix_seconds / 30;
    let mut matched = 0u8;
    for candidate in [step.checked_sub(1), Some(step), step.checked_add(1)]
        .into_iter()
        .flatten()
    {
        let expected = format!("{:06}", code(secret, candidate));
        let mut difference = 0u8;
        for (a, b) in expected.bytes().zip(input.bytes()) {
            difference |= a ^ b;
        }
        matched |= u8::from(difference == 0);
    }
    matched != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_6238_sha1_vector() {
        let key = b"12345678901234567890";
        assert_eq!(code(key, 59 / 30), 287082);
        assert_eq!(code(key, 1111111109 / 30), 81804);
        assert_eq!(code(key, 2000000000 / 30), 279037);
    }
    #[test]
    fn adjacent_steps_and_input() {
        let key = b"12345678901234567890";
        assert!(verify(key, "287082", 60));
        assert!(!verify(key, "287082", 120));
        assert!(!verify(key, "28708x", 59));
    }
}
