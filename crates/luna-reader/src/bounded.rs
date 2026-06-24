use crate::endian::Endian;
use crate::error::{ReadError, ReadErrorKind};
use luna_base::ids::ByteSpan;

#[derive(Clone, Debug)]
pub struct BoundedReader<'a> {
    bytes: &'a [u8],
    offset: usize,
    endian: Endian,
}

impl<'a> BoundedReader<'a> {
    pub fn new(bytes: &'a [u8], endian: Endian) -> Self {
        Self {
            bytes,
            offset: 0,
            endian,
        }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    pub fn set_endian(&mut self, endian: Endian) {
        self.endian = endian;
    }

    pub fn read_u8(&mut self) -> Result<u8, ReadError> {
        let bytes = self.read_exact(1)?;
        Ok(bytes[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, ReadError> {
        let bytes = self.read_exact(2)?;
        let mut buf = [0_u8; 2];
        buf.copy_from_slice(bytes);
        Ok(match self.endian {
            Endian::Little => u16::from_le_bytes(buf),
            Endian::Big => u16::from_be_bytes(buf),
        })
    }

    pub fn read_u32(&mut self) -> Result<u32, ReadError> {
        let bytes = self.read_exact(4)?;
        let mut buf = [0_u8; 4];
        buf.copy_from_slice(bytes);
        Ok(match self.endian {
            Endian::Little => u32::from_le_bytes(buf),
            Endian::Big => u32::from_be_bytes(buf),
        })
    }

    pub fn read_u64(&mut self) -> Result<u64, ReadError> {
        let bytes = self.read_exact(8)?;
        let mut buf = [0_u8; 8];
        buf.copy_from_slice(bytes);
        Ok(match self.endian {
            Endian::Little => u64::from_le_bytes(buf),
            Endian::Big => u64::from_be_bytes(buf),
        })
    }

    pub fn read_uint(&mut self, width: usize) -> Result<u64, ReadError> {
        match width {
            1 => Ok(u64::from(self.read_u8()?)),
            2 => Ok(u64::from(self.read_u16()?)),
            4 => Ok(u64::from(self.read_u32()?)),
            8 => self.read_u64(),
            _ => Err(ReadError::new(
                ReadErrorKind::Overflow,
                self.offset,
                format!("unsupported integer width {width}"),
            )),
        }
    }

    pub fn read_uleb128(&mut self) -> Result<u64, ReadError> {
        let start = self.offset;
        let mut value = 0_u64;
        let mut shift = 0_u32;
        loop {
            if shift >= 64 {
                return Err(ReadError::new(
                    ReadErrorKind::InvalidLeb128,
                    start,
                    "ULEB128 value exceeds 64 bits",
                ));
            }
            let byte = self.read_u8()?;
            let chunk = u64::from(byte & 0x7f);
            if shift == 63 && chunk > 1 {
                return Err(ReadError::new(
                    ReadErrorKind::InvalidLeb128,
                    start,
                    "ULEB128 value exceeds 64 bits",
                ));
            }
            let shifted = chunk.checked_shl(shift).ok_or_else(|| {
                ReadError::new(
                    ReadErrorKind::InvalidLeb128,
                    start,
                    "ULEB128 value exceeds 64 bits",
                )
            })?;
            value = value.checked_add(shifted).ok_or_else(|| {
                ReadError::new(
                    ReadErrorKind::InvalidLeb128,
                    start,
                    "ULEB128 value exceeds 64 bits",
                )
            })?;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift = shift.checked_add(7).ok_or_else(|| {
                ReadError::new(
                    ReadErrorKind::InvalidLeb128,
                    start,
                    "ULEB128 value exceeds 64 bits",
                )
            })?;
        }
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ReadError> {
        let end = self.offset.checked_add(len).ok_or_else(|| {
            ReadError::new(ReadErrorKind::Overflow, self.offset, "read length overflow")
        })?;
        if end > self.bytes.len() {
            return Err(ReadError::new(
                ReadErrorKind::Truncated,
                self.offset,
                format!("needed {len} bytes but only {} remain", self.remaining()),
            ));
        }
        let start = self.offset;
        self.offset = end;
        Ok(&self.bytes[start..end])
    }

    pub fn align_to(&mut self, alignment: usize) -> Result<(), ReadError> {
        if alignment == 0 || !alignment.is_power_of_two() {
            return Err(ReadError::new(
                ReadErrorKind::InvalidAlignment,
                self.offset,
                format!("invalid alignment {alignment}"),
            ));
        }
        let mask = alignment - 1;
        let aligned = self.offset.checked_add(mask).ok_or_else(|| {
            ReadError::new(ReadErrorKind::Overflow, self.offset, "align overflow")
        })? & !mask;
        if aligned > self.bytes.len() {
            return Err(ReadError::new(
                ReadErrorKind::Truncated,
                self.offset,
                "alignment skips past end of input",
            ));
        }
        self.offset = aligned;
        Ok(())
    }

    pub fn span_from(&self, start: usize) -> ByteSpan {
        ByteSpan::new(start, self.offset.saturating_sub(start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_and_big_endian_numbers() {
        let mut little = BoundedReader::new(&[0x34, 0x12], Endian::Little);
        let mut big = BoundedReader::new(&[0x12, 0x34], Endian::Big);

        assert_eq!(little.read_u16(), Ok(0x1234));
        assert_eq!(big.read_u16(), Ok(0x1234));
    }

    #[test]
    fn truncated_read_reports_offset() {
        let mut reader = BoundedReader::new(&[1, 2], Endian::Little);
        let error = reader.read_u32().err().map(|err| (err.kind, err.offset.0));

        assert_eq!(error, Some((ReadErrorKind::Truncated, 0)));
    }

    #[test]
    fn reads_uleb128() {
        let mut reader = BoundedReader::new(&[0xe5, 0x8e, 0x26], Endian::Little);

        assert_eq!(reader.read_uleb128(), Ok(624_485));
    }

    #[test]
    fn read_exact_failure_does_not_advance_offset() {
        let mut reader = BoundedReader::new(&[0x01, 0x02], Endian::Little);

        let err = reader.read_exact(4).err().unwrap();
        assert_eq!(err.kind, ReadErrorKind::Truncated);
        assert_eq!(reader.offset(), 0);
    }

    #[test]
    fn align_to_advances_to_power_of_two_boundary() {
        let mut reader = BoundedReader::new(&[1, 2, 3, 4, 5], Endian::Little);

        reader.read_u8().unwrap();
        reader.align_to(4).unwrap();

        assert_eq!(reader.offset(), 4);
    }

    #[test]
    fn invalid_alignment_is_rejected() {
        let mut reader = BoundedReader::new(&[1, 2, 3], Endian::Little);

        assert_eq!(
            reader.align_to(0).err().map(|err| err.kind),
            Some(ReadErrorKind::InvalidAlignment)
        );
        assert_eq!(reader.offset(), 0);

        assert_eq!(
            reader.align_to(3).err().map(|err| err.kind),
            Some(ReadErrorKind::InvalidAlignment)
        );
        assert_eq!(reader.offset(), 0);
    }

    #[test]
    fn uleb128_overflow_is_rejected() {
        let mut reader = BoundedReader::new(
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            Endian::Little,
        );

        let error = reader.read_uleb128().err().unwrap();
        assert_eq!(error.kind, ReadErrorKind::InvalidLeb128);
    }
}
