// Rust translation of naiveproxy-go e610e492 internal/components/embedder_support/uname_linux.go (no upstream C++ file).

pub(super) fn uname_machine() -> String {
    // SAFETY: utsname is a struct of char arrays, for which all zeroes is
    // valid, and uname only writes to the struct it is given.
    let info = unsafe {
        let mut info: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut info) != 0 {
            return String::new();
        }
        info
    };
    let machine: Vec<u8> = info
        .machine
        .iter()
        .map(|&c| c as u8)
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf8_lossy(&machine).into_owned()
}
