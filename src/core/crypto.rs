/*!
 * WPA/WPA2 Cryptographic functions (Optimized)
 *
 * Implements the cryptographic algorithms used in WPA/WPA2:
 * - PMK (Pairwise Master Key) derivation using PBKDF2-HMAC-SHA1
 * - PTK (Pairwise Transient Key) derivation using PRF
 * - MIC (Message Integrity Code) calculation and verification
 *
 * Performance optimizations:
 * - Hardware-accelerated PBKDF2 (SHA-NI when available)
 * - Zero-allocation password verification path
 * - Inline hot paths
 *
 * References:
 * - IEEE 802.11i-2004 standard
 * - RFC 2898 (PBKDF2)
 */

use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type Aes128Cmac = Cmac<Aes128>;

/// Constant for PRF expansion
const PRF_LABEL: &[u8] = b"Pairwise key expansion";

/// RSN PMKID label (IEEE 802.11i): PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AA || SPA)
const PMKID_LABEL: &[u8] = b"PMK Name";

/// WPA2 PBKDF2 iteration count (IEEE 802.11i standard)
const PBKDF2_ITERATIONS: u32 = 4096;

/// Calculate PMK (Pairwise Master Key) from passphrase and SSID using HMAC-SHA1 (WPA2)
/// Uses hardware-accelerated PBKDF2 when SHA-NI is available
#[inline(always)]
pub fn calculate_pmk(passphrase: &str, ssid: &str) -> [u8; 32] {
    let mut pmk = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha1>(
        passphrase.as_bytes(),
        ssid.as_bytes(),
        PBKDF2_ITERATIONS,
        &mut pmk,
    );
    pmk
}

/// Calculate PMK from raw bytes (avoids UTF-8 validation overhead)
#[inline(always)]
pub fn calculate_pmk_bytes(passphrase: &[u8], ssid: &[u8]) -> [u8; 32] {
    let mut pmk = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, ssid, PBKDF2_ITERATIONS, &mut pmk);
    pmk
}

/// Calculate PMK using HMAC-SHA256 (WPA2-SHA256/WPA3)
#[inline(always)]
pub fn calculate_pmk_sha256(passphrase: &str, ssid: &str) -> [u8; 32] {
    let mut pmk = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        passphrase.as_bytes(),
        ssid.as_bytes(),
        PBKDF2_ITERATIONS,
        &mut pmk,
    );
    pmk
}

/// Calculate PMK SHA256 from raw bytes
#[inline(always)]
pub fn calculate_pmk_sha256_bytes(passphrase: &[u8], ssid: &[u8]) -> [u8; 32] {
    let mut pmk = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase, ssid, PBKDF2_ITERATIONS, &mut pmk);
    pmk
}

/// Calculate PTK (Pairwise Transient Key) from PMK and handshake data
#[inline(always)]
pub fn calculate_ptk(
    pmk: &[u8; 32],
    ap_mac: &[u8; 6],
    client_mac: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    key_version: u8,
) -> [u8; 64] {
    // Concatenate: min(AA, SPA) || max(AA, SPA) || min(ANonce, SNonce) || max(ANonce, SNonce)
    let mut data = [0u8; 76];

    // Compare and order MAC addresses
    if ap_mac < client_mac {
        data[0..6].copy_from_slice(ap_mac);
        data[6..12].copy_from_slice(client_mac);
    } else {
        data[0..6].copy_from_slice(client_mac);
        data[6..12].copy_from_slice(ap_mac);
    }

    // Compare and order nonces
    if anonce < snonce {
        data[12..44].copy_from_slice(anonce);
        data[44..76].copy_from_slice(snonce);
    } else {
        data[12..44].copy_from_slice(snonce);
        data[44..76].copy_from_slice(anonce);
    }

    if key_version == 3 {
        kdf_sha256(pmk, PRF_LABEL, &data)
    } else {
        prf_512(pmk, PRF_LABEL, &data)
    }
}

/// PRF-512: Pseudo-Random Function to generate 64 bytes from PMK (SHA1 based)
#[inline(always)]
fn prf_512(key: &[u8], prefix: &[u8], data: &[u8]) -> [u8; 64] {
    let mut result = [0u8; 64];
    let mut input = [0u8; 128];
    let mut pos = 0;

    input[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    input[pos] = 0;
    pos += 1;
    input[pos..pos + data.len()].copy_from_slice(data);
    pos += data.len();

    let counter_pos = pos;
    pos += 1;
    let input_len = pos;

    for i in 0..4u8 {
        input[counter_pos] = i;
        let mut mac = HmacSha1::new_from_slice(key).expect("HMAC key");
        mac.update(&input[..input_len]);
        let hash = mac.finalize().into_bytes();

        let start = i as usize * 20;
        let end = std::cmp::min(start + 20, 64);
        result[start..end].copy_from_slice(&hash[..end - start]);
    }
    result
}

/// KDF-SHA256: Key Derivation Function for WPA2-SHA256 / WPA3
#[inline(always)]
fn kdf_sha256(key: &[u8], label: &[u8], context: &[u8]) -> [u8; 64] {
    let mut result = [0u8; 64];
    let iterations: u16 = 2;
    let length_bits: u16 = 512;

    for i in 1..=iterations {
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
        mac.update(&i.to_le_bytes());
        mac.update(label);
        mac.update(context);
        mac.update(&length_bits.to_le_bytes());

        let hash = mac.finalize().into_bytes();
        let start = ((i - 1) * 32) as usize;
        let end = start + 32;

        if end <= 64 {
            result[start..end].copy_from_slice(&hash);
        }
    }

    result
}

/// Calculate MIC (Message Integrity Code) for EAPOL frame
#[inline(always)]
pub fn calculate_mic(kck: &[u8; 16], eapol_frame: &[u8], key_version: u8) -> [u8; 16] {
    let mut result = [0u8; 16];

    match key_version {
        1 => {
            use hmac::Hmac;
            use md5::Md5;
            type HmacMd5 = Hmac<Md5>;
            let mut mac = HmacMd5::new_from_slice(kck).expect("HMAC key");
            mac.update(eapol_frame);
            result.copy_from_slice(&mac.finalize().into_bytes());
        }
        3 => {
            use cmac::Mac;
            let mut mac = Aes128Cmac::new_from_slice(kck).expect("CMAC key");
            mac.update(eapol_frame);
            result.copy_from_slice(&mac.finalize().into_bytes());
        }
        _ => {
            let mut mac = HmacSha1::new_from_slice(kck).expect("HMAC key");
            mac.update(eapol_frame);
            let hash = mac.finalize().into_bytes();
            result.copy_from_slice(&hash[..16]);
        }
    }
    result
}

/// Verify if a password is correct by comparing calculated MIC with captured MIC
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn verify_password(
    password: &str,
    ssid: &str,
    ap_mac: &[u8; 6],
    client_mac: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    eapol_frame: &[u8],
    captured_mic: &[u8],
    key_version: u8,
) -> bool {
    verify_password_bytes(
        password.as_bytes(),
        ssid.as_bytes(),
        ap_mac,
        client_mac,
        anonce,
        snonce,
        eapol_frame,
        captured_mic,
        key_version,
    )
}

/// Zero-allocation password verification using raw bytes
/// This is the hot path - every CPU cycle matters here
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn verify_password_bytes(
    password: &[u8],
    ssid: &[u8],
    ap_mac: &[u8; 6],
    client_mac: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    eapol_frame: &[u8],
    captured_mic: &[u8],
    key_version: u8,
) -> bool {
    // Early exit for invalid MIC length
    if captured_mic.len() != 16 {
        return false;
    }

    // Step 1: Calculate PMK (PBKDF2 - 99% of CPU time is here)
    let pmk = if key_version == 3 {
        calculate_pmk_sha256_bytes(password, ssid)
    } else {
        calculate_pmk_bytes(password, ssid)
    };

    // Step 2: Calculate PTK
    let ptk = calculate_ptk(&pmk, ap_mac, client_mac, anonce, snonce, key_version);

    // Step 3: Calculate MIC using KCK (first 16 bytes of PTK)
    let kck: &[u8; 16] = ptk[0..16].try_into().unwrap();
    let calculated_mic = calculate_mic(kck, eapol_frame, key_version);

    // Step 4: Constant-time comparison (prevents timing attacks)
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= calculated_mic[i] ^ captured_mic[i];
    }
    diff == 0
}

/// Calculate the RSN PMKID from a PMK and the AP/STA MAC addresses.
///
/// `PMKID = truncate-128(HMAC-SHA1(PMK, "PMK Name" || AP_MAC || STA_MAC))`
/// (IEEE 802.11i / RSN). Used by the clientless PMKID attack.
#[inline]
pub fn calculate_pmkid(pmk: &[u8; 32], ap_mac: &[u8; 6], client_mac: &[u8; 6]) -> [u8; 16] {
    let mut mac = HmacSha1::new_from_slice(pmk).expect("HMAC key");
    mac.update(PMKID_LABEL);
    mac.update(ap_mac);
    mac.update(client_mac);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag[..16]);
    out
}

/// Verify a candidate passphrase against a captured PMKID (clientless attack).
///
/// Mirrors [`verify_password_bytes`] for the PMKID path: a PMKID-only capture
/// carries no 4-way-handshake MIC, so the EAPOL-MIC check cannot be used.
/// Derive the WPA2 PMK (PBKDF2-HMAC-SHA1), compute the PMKID and compare it to
/// the captured one in constant time.
#[inline]
pub fn verify_pmkid_bytes(
    password: &[u8],
    ssid: &[u8],
    ap_mac: &[u8; 6],
    client_mac: &[u8; 6],
    captured_pmkid: &[u8; 16],
) -> bool {
    let pmk = calculate_pmk_bytes(password, ssid);
    let pmkid = calculate_pmkid(&pmk, ap_mac, client_mac);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= pmkid[i] ^ captured_pmkid[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn test_pmk_calculation() {
        let passphrase = "password";
        let ssid = "IEEE";
        let pmk = calculate_pmk(passphrase, ssid);
        assert_eq!(pmk.len(), 32);

        let pmk2 = calculate_pmk(passphrase, ssid);
        assert_eq!(pmk, pmk2);
    }

    /// PMK derivation against the canonical IEEE 802.11i-2004 test vectors
    /// (PBKDF2-HMAC-SHA1, 4096 iterations, 32-byte output). These are the
    /// reference values published in the standard's test suite.
    #[test]
    fn test_pmk_published_vectors() {
        assert_eq!(
            to_hex(&calculate_pmk("password", "IEEE")),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        );
        assert_eq!(
            to_hex(&calculate_pmk("ThisIsAPassword", "ThisIsASSID")),
            "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"
        );
    }

    /// PMKID derivation for a WPA2-PSK network, cross-checked against an
    /// independent reference (Python `hashlib.pbkdf2_hmac` + `hmac`):
    /// passphrase "hashcat!", SSID "hashcat-essid",
    /// AP 46:04:ba:73:4d:4e, STA 89:ac:f0:e7:61:f4.
    #[test]
    fn test_pmkid_vector() {
        let ap_mac = [0x46, 0x04, 0xba, 0x73, 0x4d, 0x4e];
        let client_mac = [0x89, 0xac, 0xf0, 0xe7, 0x61, 0xf4];
        let pmk = calculate_pmk_bytes(b"hashcat!", b"hashcat-essid");
        let pmkid = calculate_pmkid(&pmk, &ap_mac, &client_mac);
        assert_eq!(to_hex(&pmkid), "9b66270d6f81677ed8ae9970986d5822");

        // verify_pmkid_bytes accepts the right passphrase and rejects a wrong one.
        let captured = pmkid;
        assert!(verify_pmkid_bytes(
            b"hashcat!",
            b"hashcat-essid",
            &ap_mac,
            &client_mac,
            &captured
        ));
        assert!(!verify_pmkid_bytes(
            b"wrongpass",
            b"hashcat-essid",
            &ap_mac,
            &client_mac,
            &captured
        ));
    }

    #[test]
    fn test_ptk_calculation() {
        let pmk = [0u8; 32];
        let ap_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let client_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let anonce = [0u8; 32];
        let snonce = [1u8; 32];

        let ptk = calculate_ptk(&pmk, &ap_mac, &client_mac, &anonce, &snonce, 2);
        assert_eq!(ptk.len(), 64);
    }
}
