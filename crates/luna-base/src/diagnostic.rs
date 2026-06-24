use crate::origin::Origin;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticSeverity {
    Note,
    Warning,
    Error,
    Fatal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticStage {
    Input,
    Parse,
    Decode,
    Validate,
    Mir,
    Graph,
    Ssa,
    Region,
    Symbol,
    Ast,
    Emit,
    Api,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticCode {
    UnknownFormat,
    UnsupportedDialectFlag,
    TruncatedInput,
    InvalidHeader,
    InvalidCount,
    InvalidConstant,
    InvalidOpcode,
    InvalidOperand,
    MalformedControlTarget,
    AnalysisBudgetExceeded,
    UnsupportedFeature,
    UnsupportedControl,
    LuaOutputUnavailable,
    VerifierViolation,
}

pub type DiagnosticKind = DiagnosticCode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryAction {
    Continue,
    LocalFallback,
    UnknownControlExit,
    Abort,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelatedOrigin {
    pub origin: Origin,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub severity: DiagnosticSeverity,
    pub stage: DiagnosticStage,
    pub origin: Origin,
    pub related: Vec<RelatedOrigin>,
    pub message: String,
    pub recovery: Option<RecoveryAction>,
}

impl Diagnostic {
    pub fn new(code: DiagnosticKind, origin: Origin, message: impl Into<String>) -> Self {
        Self::builder(
            code,
            DiagnosticSeverity::Error,
            DiagnosticStage::Api,
            origin,
            message,
        )
        .build()
    }

    pub fn builder(
        code: DiagnosticCode,
        severity: DiagnosticSeverity,
        stage: DiagnosticStage,
        origin: Origin,
        message: impl Into<String>,
    ) -> DiagnosticBuilder {
        DiagnosticBuilder {
            code,
            severity,
            stage,
            origin,
            related: Vec::new(),
            message: message.into(),
            recovery: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticBuilder {
    code: DiagnosticCode,
    severity: DiagnosticSeverity,
    stage: DiagnosticStage,
    origin: Origin,
    related: Vec<RelatedOrigin>,
    message: String,
    recovery: Option<RecoveryAction>,
}

impl DiagnosticBuilder {
    pub fn with_related(mut self, origin: Origin, message: impl Into<String>) -> Self {
        self.related.push(RelatedOrigin {
            origin,
            message: message.into(),
        });
        self
    }

    pub fn with_recovery(mut self, recovery: RecoveryAction) -> Self {
        self.recovery = Some(recovery);
        self
    }

    pub fn build(self) -> Diagnostic {
        let Self {
            code,
            severity,
            stage,
            origin,
            related,
            message,
            recovery,
        } = self;
        Diagnostic {
            code,
            severity,
            stage,
            origin,
            related,
            message,
            recovery,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FatalError {
    pub diagnostic: Diagnostic,
}

impl FatalError {
    pub fn new(kind: DiagnosticKind, origin: Origin, message: impl Into<String>) -> Self {
        Self {
            diagnostic: Diagnostic::new(kind, origin, message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::PassOutcome;
    use crate::ids::ByteSpan;

    #[test]
    fn diagnostic_carries_stage_severity_and_code() {
        let diagnostic = Diagnostic::builder(
            DiagnosticCode::MalformedControlTarget,
            DiagnosticSeverity::Error,
            DiagnosticStage::Mir,
            Origin::bytes(ByteSpan::new(4, 2)),
            "jump target is not a MIR block entry",
        )
        .with_recovery(RecoveryAction::Abort)
        .build();

        assert_eq!(diagnostic.code, DiagnosticCode::MalformedControlTarget);
        assert_eq!(diagnostic.severity, DiagnosticSeverity::Error);
        assert_eq!(diagnostic.stage, DiagnosticStage::Mir);
        assert_eq!(diagnostic.recovery, Some(RecoveryAction::Abort));
        assert_eq!(diagnostic.message, "jump target is not a MIR block entry");
    }

    #[test]
    fn pass_outcome_distinguishes_complete_partial_and_failed() {
        let warning = Diagnostic::builder(
            DiagnosticCode::UnsupportedFeature,
            DiagnosticSeverity::Warning,
            DiagnosticStage::Region,
            Origin::unknown(),
            "local fallback region inserted",
        )
        .with_recovery(RecoveryAction::LocalFallback)
        .build();

        let complete = PassOutcome::complete(7u8);
        assert!(complete.is_complete());

        let partial = PassOutcome::partial(8u8, vec![warning.clone()]);
        assert!(partial.is_partial());
        assert_eq!(partial.diagnostics(), std::slice::from_ref(&warning));

        let failed = PassOutcome::<u8>::failed(warning.clone());
        assert!(failed.is_failed());
        assert_eq!(failed.diagnostics(), &[warning]);
    }
}
