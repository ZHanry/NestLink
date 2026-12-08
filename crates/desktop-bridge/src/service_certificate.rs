use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

const MAX_CA_BUNDLE_FILE_BYTES: usize = 192 * 1024;

pub fn read_ca_bundle(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_CA_BUNDLE_FILE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid certificate bundle size",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CA_BUNDLE_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > MAX_CA_BUNDLE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid certificate bundle size",
        ));
    }
    parse_ca_bundle(bytes)
        .map_err(|()| io::Error::new(io::ErrorKind::InvalidData, "invalid certificate bundle"))
}

fn parse_ca_bundle(bytes: Vec<u8>) -> Result<Vec<Vec<u8>>, ()> {
    if bytes.is_empty() || bytes.len() > MAX_CA_BUNDLE_FILE_BYTES {
        return Err(());
    }
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return if bytes.len() <= 16_384 {
            Ok(vec![bytes])
        } else {
            Err(())
        };
    };
    if text.contains("-----BEGIN ") && !text.contains(BEGIN) {
        return Err(());
    }
    if !text.contains(BEGIN) {
        return if bytes.len() <= 16_384 {
            Ok(vec![bytes])
        } else {
            Err(())
        };
    }

    let mut lines = text.lines().map(str::trim);
    let mut certificates = Vec::new();
    loop {
        while lines.clone().next().is_some_and(|line| line.is_empty()) {
            lines.next();
        }
        let Some(begin) = lines.next() else {
            break;
        };
        if begin != BEGIN || certificates.len() == 8 {
            return Err(());
        }
        let mut encoded = String::new();
        let mut found_end = false;
        for line in lines.by_ref() {
            if line == END {
                found_end = true;
                break;
            }
            if line.is_empty()
                || !line
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
            {
                return Err(());
            }
            encoded.push_str(line);
            if encoded.len() > 22_000 {
                return Err(());
            }
        }
        if !found_end {
            return Err(());
        }
        let certificate = BASE64_STANDARD.decode(encoded).map_err(|_| ())?;
        if !(1..=16_384).contains(&certificate.len()) {
            return Err(());
        }
        certificates.push(certificate);
    }
    if certificates.is_empty() {
        Err(())
    } else {
        Ok(certificates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ca_reader_accepts_bounded_der_and_pem_bundles() {
        assert_eq!(parse_ca_bundle(vec![1, 2, 3]), Ok(vec![vec![1, 2, 3]]));
        assert_eq!(
            parse_ca_bundle(
                b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n".to_vec(),
            ),
            Ok(vec![vec![1, 2, 3], vec![4, 5, 6]]),
        );
    }

    #[test]
    fn local_ca_reader_rejects_malformed_and_unbounded_bundles() {
        assert!(
            parse_ca_bundle(
                b"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----".to_vec(),
            )
            .is_err()
        );
        assert!(parse_ca_bundle(vec![0; 16_385]).is_err());
        assert!(parse_ca_bundle(vec![0; MAX_CA_BUNDLE_FILE_BYTES + 1]).is_err());
    }
}
