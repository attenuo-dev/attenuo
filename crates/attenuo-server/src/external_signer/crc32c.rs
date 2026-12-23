//! CRC32C (Castagnoli), the checksum Google Cloud KMS puts on what it sends and takes. It finds
//! damage on the way; it proves nothing about who sent the bytes.

/// The polynomial 0x1EDC6F41, its bits reversed.
const POLYNOMIAL: u32 = 0x82f6_3b78;

/// The checksum of each byte alone.
const TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    let mut byte = 0u32;
    while i < table.len() {
        let mut crc = byte;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ POLYNOMIAL
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
        byte += 1;
    }
    table
};

/// The CRC32C of `bytes`.
pub(super) fn crc32c(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, byte| {
        let index = usize::from(crc.to_le_bytes()[0] ^ byte);
        (crc >> 8) ^ TABLE[index]
    })
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    /// The examples of RFC 3720 appendix B.4, which prints the checksum's bytes from the lowest
    /// on, and the check value of the algorithm.
    #[test]
    fn the_examples_of_rfc_3720() {
        let up: Vec<u8> = (0..32).collect();
        let down: Vec<u8> = (0..32).rev().collect();
        #[rustfmt::skip]
        let read_command = [
            0x01, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x18,
            0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for (bytes, printed) in [
            (&[0u8; 32][..], [0xaa, 0x36, 0x91, 0x8a]),
            (&[0xffu8; 32][..], [0x43, 0xab, 0xa8, 0x62]),
            (&up[..], [0x4e, 0x79, 0xdd, 0x46]),
            (&down[..], [0x5c, 0xdb, 0x3f, 0x11]),
            (&read_command[..], [0x56, 0x3a, 0x96, 0xd9]),
        ] {
            assert_eq!(crc32c(bytes).to_le_bytes(), printed, "{bytes:?}");
        }
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
    }
}
