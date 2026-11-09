//! Bounded binary reader; counts are checked against remaining input before
//! allocation, so hostile length prefixes cannot request unbounded capacity.

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid v3 encoding")]
pub struct Invalid;

pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Invalid> {
        let out = self.0.get(..n).ok_or(Invalid)?;
        self.0 = &self.0[n..];
        Ok(out)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Invalid> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Result<u8, Invalid> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u32(&mut self) -> Result<u32, Invalid> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, Invalid> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn count(&mut self, width: usize) -> Result<usize, Invalid> {
        let n = self.u32()? as usize;
        if n > self.0.len() / width {
            return Err(Invalid);
        }
        Ok(n)
    }
    pub fn done(self) -> Result<(), Invalid> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Invalid)
        }
    }
}

pub(crate) fn count(b: &mut Vec<u8>, n: usize) -> Result<(), Invalid> {
    b.extend_from_slice(&u32::try_from(n).map_err(|_| Invalid)?.to_le_bytes());
    Ok(())
}
