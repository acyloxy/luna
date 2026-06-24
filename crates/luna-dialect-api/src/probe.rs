use crate::dialect::DialectFamily;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProbeConfidence {
    No,
    Maybe,
    Likely,
    Certain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeResult {
    pub family: DialectFamily,
    pub confidence: ProbeConfidence,
    pub reason: &'static str,
}

impl ProbeResult {
    pub const fn no(family: DialectFamily, reason: &'static str) -> Self {
        Self {
            family,
            confidence: ProbeConfidence::No,
            reason,
        }
    }

    pub const fn maybe(family: DialectFamily, reason: &'static str) -> Self {
        Self {
            family,
            confidence: ProbeConfidence::Maybe,
            reason,
        }
    }

    pub const fn likely(family: DialectFamily, reason: &'static str) -> Self {
        Self {
            family,
            confidence: ProbeConfidence::Likely,
            reason,
        }
    }

    pub const fn certain(family: DialectFamily, reason: &'static str) -> Self {
        Self {
            family,
            confidence: ProbeConfidence::Certain,
            reason,
        }
    }
}
