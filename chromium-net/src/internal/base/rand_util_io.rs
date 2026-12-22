// Rust entropy source for base::RandBytes (internal/base/rand_util_io.go in naiveproxy-go e610e492).

use std::io::{self, Read};

// The client uses the host random source: `source` is `None`. Tests may
// supply a reader to replay the same sequence of bytes, including short
// reads and errors.
//
// The reader is read until `output` is full, like io.ReadFull in the Go
// version: a reader that ends before the first byte fails with "EOF", one
// that ends later with "unexpected EOF". Both are of the kind
// io::ErrorKind::UnexpectedEof.
pub(super) fn rand_bytes(source: Option<&mut (dyn Read + '_)>, output: &mut [u8]) -> io::Result<()> {
    let Some(source) = source else {
        return getrandom::fill(output).map_err(|err| match err.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::other(err.to_string()),
        });
    };
    let mut n = 0;
    while n < output.len() {
        match source.read(&mut output[n..]) {
            Ok(0) => {
                let message = if n == 0 { "EOF" } else { "unexpected EOF" };
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, message));
            }
            Ok(read) => n += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}
