//! The reader of a `ca_pem_path` file: its bounds, and what counts as a certificate.

use attenuo_kms::ca_file::{certificates, read, MAX_CA_FILE_BYTES};

fn ca() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::new(vec!["ca.test".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem()
}

#[test]
fn a_file_is_read_up_to_its_limit_and_only_a_regular_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ca.pem");
    let limit = usize::try_from(MAX_CA_FILE_BYTES).unwrap();
    std::fs::write(&path, vec![b' '; limit]).unwrap();
    assert_eq!(read(&path).unwrap().len(), limit);
    std::fs::write(&path, vec![b' '; limit + 1]).unwrap();
    let e = read(&path).unwrap_err();
    assert!(e.contains("larger than 1 MiB"), "{e}");
    let e = read(dir.path()).unwrap_err();
    assert!(e.contains("not a regular file"), "{e}");
    let missing = dir.path().join("missing.pem");
    let e = read(&missing).unwrap_err();
    assert!(e.contains("cannot read the file"), "{e}");
    // The caller names the path.
    assert!(!e.contains("missing.pem"), "{e}");
}

/// A file of the kernel says that it is empty and then gives more: the bound holds while the
/// file is read, not only by the size it gives first.
#[test]
#[cfg(target_os = "linux")]
fn the_limit_holds_for_a_file_that_gives_no_size() {
    let path = std::path::Path::new("/proc/kallsyms");
    let size = std::fs::metadata(path).map(|m| m.len());
    let all = std::fs::read(path).map(|b| b.len() as u64);
    let (Ok(0), Ok(all)) = (size, all) else {
        return;
    };
    if all > MAX_CA_FILE_BYTES {
        let e = read(path).unwrap_err();
        assert!(e.contains("larger than 1 MiB"), "{e}");
    }
}

#[test]
fn every_certificate_counts_and_a_file_without_one_is_refused() {
    let two = format!("{}{}", ca(), ca());
    assert_eq!(certificates(two.as_bytes()).unwrap().len(), 2);
    let e = certificates(b" \n").unwrap_err();
    assert!(e.contains("empty"), "{e}");
    let e = certificates(b"not a certificate\n").unwrap_err();
    assert!(e.contains("no PEM certificate"), "{e}");
}
