//! Marking the process not dumpable. In a test binary of its own, since the mark is for the
//! whole process and cannot be taken back.

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn marking_the_process_not_dumpable() {
    use attenuo_kms::process::{is_dumpable, mark_not_dumpable, Dumpable};
    if is_dumpable() != Some(true) {
        eprintln!("skipped: this process started not dumpable, so the mark cannot be seen");
        return;
    }
    assert_eq!(mark_not_dumpable().unwrap(), Dumpable::Marked);
    assert_eq!(is_dumpable(), Some(false));
    // Again does nothing more.
    assert_eq!(mark_not_dumpable().unwrap(), Dumpable::Marked);
    assert_eq!(is_dumpable(), Some(false));
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[test]
fn elsewhere_there_is_no_mark() {
    use attenuo_kms::process::{is_dumpable, mark_not_dumpable, Dumpable};
    assert_eq!(mark_not_dumpable().unwrap(), Dumpable::Unsupported);
    assert_eq!(is_dumpable(), None);
}
