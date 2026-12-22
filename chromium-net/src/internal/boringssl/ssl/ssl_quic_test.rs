// Rust translation of internal/boringssl/ssl/ssl_quic_test.go (naiveproxy-go e610e492).

use super::*;

/// Tests which do not model QUICHE's event loop can hand bytes directly to
/// the client and wait until it needs more input.
impl QUICConn {
    pub(super) fn start(&mut self) -> Result<(), Error> {
        self.init()?;
        self.advance_handshake()
    }

    pub(super) fn handle_data(&mut self, level: EncryptionLevel, data: &[u8]) -> Result<(), Error> {
        if let Err(err) = self.provide_quic_data(level, data) {
            if self.started && self.read_err.is_none() && self.write_shutdown == SHUTDOWN_NONE {
                self.set_read_error(&err);
            }
            return Err(err);
        }
        if self.hs.is_some() {
            return self.advance_handshake();
        }
        self.process_quic_post_handshake()
    }

    pub(super) fn advance_handshake(&mut self) -> Result<(), Error> {
        match self.do_handshake() {
            Err(err) if err == ErrWantRead => Ok(()),
            result => result,
        }
    }
}
