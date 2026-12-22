// Rust translation of naiveproxy-go e610e492 internal/components/embedder_support/uname_other.go (no upstream C++ file).

/// Only the high-entropy fields need the Linux machine name. The preamble
/// always uses the unified platform string and the low-entropy hints.
pub(super) fn uname_machine() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "x86" => "i686",
        "aarch64" => "aarch64",
        arch => arch,
    }
    .to_string()
}
