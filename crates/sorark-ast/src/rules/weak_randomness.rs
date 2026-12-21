//! `ARK-CRYPTO-001`: Predictable randomness derived from ledger timestamp or sequence.

use super::AstRule;
use crate::parser::AstAnalysisContext;
use sorark_ir::{Confidence, Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan};

/// `ARK-CRYPTO-001`: Flags `env.ledger().timestamp() % ...` and `env.ledger().sequence() % ...`
/// (including via local bindings), which are predictable and validator-manipulable.
pub struct WeakLedgerRandomnessRule;

impl AstRule for WeakLedgerRandomnessRule {
    fn id(&self) -> &'static str {
        "ARK-CRYPTO-001"
    }

    fn title(&self) -> &'static str {
        "Predictable Randomness from Ledger Timestamp or Sequence"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::StorageSafety
    }

    fn default_severity(&self) -> Severity {
        Severity::Warning
    }

    fn check(&self, ctx: &AstAnalysisContext, _config: &SorarkConfig) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            for site in &func.weak_randomness_sites {
                if ctx.is_suppressed(&func.file, site.line, self.id()) {
                    continue;
                }
                out.push(
                    Diagnostic::builder(
                        self.id(),
                        self.title(),
                        self.category(),
                        self.default_severity(),
                    )
                    .confidence(Confidence::High)
                    .message(format!(
                        "Function `{}` derives modulo randomness from `env.ledger().{}()`, which is predictable and manipulable.",
                        func.name, site.source_method
                    ))
                    .help("Use Soroban's host PRNG (`env.prng()`) or a commit-reveal scheme instead of ledger timestamp/sequence modulo arithmetic.")
                    .span(
                        SourceSpan::new(&func.file, site.line, site.column)
                            .with_snippet(&site.snippet),
                    )
                    .contract_item(&func.name)
                    .build(),
                );
            }
        }
        out
    }
}
