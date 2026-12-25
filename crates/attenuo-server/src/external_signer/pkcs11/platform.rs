//! Where the `pkcs11` feature can be built. The file stands alone, without a dependency, so
//! `scripts/check-pkcs11-build.sh` can hand it to `rustc` and see that a build for the wrong
//! target is refused.

#[cfg(not(target_os = "linux"))]
compile_error!(
    "the `pkcs11` feature is for Linux only: the module is loaded through the descriptor it was \
     checked by (/proc/self/fd), and no other platform has a way to do that"
);

#[cfg(all(target_os = "linux", target_feature = "crt-static"))]
compile_error!(
    "the `pkcs11` feature cannot be built statically (a musl target by default, or \
     `-C target-feature=+crt-static`): a static program cannot load a shared library, and a \
     PKCS#11 module is one. Build for a glibc target, such as x86_64-unknown-linux-gnu"
);
