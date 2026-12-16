use std::io;

const DPAPI_MAGIC: &[u8; 6] = b"DPAPI1";

/// Seals sensitive key material at rest (Win32 DPAPI CryptProtectData on Windows).
pub fn seal_secret_bytes(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows::Win32::Foundation::LocalFree;
        use windows::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptProtectData(
                &in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("DPAPI seal failed: {e}")))?;

            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let mut result = Vec::with_capacity(DPAPI_MAGIC.len() + slice.len());
            result.extend_from_slice(DPAPI_MAGIC);
            result.extend_from_slice(slice);
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                out_blob.pbData as *mut _,
            )));
            let _ = null_mut::<u8>();
            Ok(result)
        }
    }
    #[cfg(not(windows))]
    {
        Ok(plaintext.to_vec())
    }
}

/// Unseals sensitive key material from disk. Transparently unseals DPAPI1 blobs on Windows
/// or returns raw legacy 32-byte seeds so they can be re-sealed on save.
pub fn unseal_secret_bytes(stored: &[u8]) -> io::Result<(Vec<u8>, bool)> {
    if stored.starts_with(DPAPI_MAGIC) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::LocalFree;
            use windows::Win32::Security::Cryptography::{
                CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
            };

            let cipher = &stored[DPAPI_MAGIC.len()..];
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: cipher.len() as u32,
                pbData: cipher.as_ptr() as *mut u8,
            };
            let mut out_blob = CRYPT_INTEGER_BLOB::default();
            unsafe {
                CryptUnprotectData(
                    &in_blob,
                    None,
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_blob,
                )
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::PermissionDenied, format!("DPAPI unseal failed: {e}"))
                })?;

                let plain =
                    std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
                let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                    out_blob.pbData as *mut _,
                )));
                return Ok((plain, false));
            }
        }
        #[cfg(not(windows))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DPAPI1 blob cannot be unsealed on non-Windows host",
            ));
        }
    }

    // Legacy plaintext key file: signal caller to migrate/re-seal at rest
    #[cfg(windows)]
    let needs_reseal = true;
    #[cfg(not(windows))]
    let needs_reseal = false;

    Ok((stored.to_vec(), needs_reseal))
}
