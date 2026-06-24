use crate::diagnostic::Diagnostic;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PassOutcome<T> {
    Complete {
        artifact: T,
        diagnostics: Vec<Diagnostic>,
    },
    Partial {
        artifact: T,
        diagnostics: Vec<Diagnostic>,
    },
    Failed {
        diagnostics: Vec<Diagnostic>,
    },
}

impl<T> PassOutcome<T> {
    pub fn complete(artifact: T) -> Self {
        Self::Complete {
            artifact,
            diagnostics: Vec::new(),
        }
    }

    pub fn partial(artifact: T, diagnostics: Vec<Diagnostic>) -> Self {
        Self::Partial {
            artifact,
            diagnostics,
        }
    }

    pub fn failed(diagnostic: Diagnostic) -> Self {
        Self::Failed {
            diagnostics: vec![diagnostic],
        }
    }

    pub fn failed_many(diagnostics: Vec<Diagnostic>) -> Self {
        Self::Failed { diagnostics }
    }

    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }

    pub fn is_partial(&self) -> bool {
        matches!(self, Self::Partial { .. })
    }

    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }

    pub fn artifact(&self) -> Option<&T> {
        match self {
            Self::Complete { artifact, .. } | Self::Partial { artifact, .. } => Some(artifact),
            Self::Failed { .. } => None,
        }
    }

    pub fn expect_artifact(&self) -> &T {
        self.artifact()
            .expect("pass outcome is expected to contain an artifact")
    }

    pub fn into_artifact(self) -> Option<T> {
        match self {
            Self::Complete { artifact, .. } | Self::Partial { artifact, .. } => Some(artifact),
            Self::Failed { .. } => None,
        }
    }

    pub fn into_parts(self) -> Result<(T, Vec<Diagnostic>), Vec<Diagnostic>> {
        match self {
            Self::Complete {
                artifact,
                diagnostics,
            }
            | Self::Partial {
                artifact,
                diagnostics,
            } => Ok((artifact, diagnostics)),
            Self::Failed { diagnostics } => Err(diagnostics),
        }
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        match self {
            Self::Complete { diagnostics, .. }
            | Self::Partial { diagnostics, .. }
            | Self::Failed { diagnostics } => diagnostics,
        }
    }

    pub fn push_diagnostic(&mut self, diagnostic: Diagnostic) {
        let current = std::mem::replace(
            self,
            Self::Failed {
                diagnostics: Vec::new(),
            },
        );
        *self = match current {
            Self::Complete {
                artifact,
                mut diagnostics,
            } => {
                diagnostics.push(diagnostic);
                Self::Partial {
                    artifact,
                    diagnostics,
                }
            }
            Self::Partial {
                artifact,
                mut diagnostics,
            } => {
                diagnostics.push(diagnostic);
                Self::Partial {
                    artifact,
                    diagnostics,
                }
            }
            Self::Failed { mut diagnostics } => {
                diagnostics.push(diagnostic);
                Self::Failed { diagnostics }
            }
        };
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Confidence {
    ExactPattern,
    ProvenByCfg,
    Heuristic,
    Fallback,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfidenceSummary {
    pub overall: Confidence,
}
