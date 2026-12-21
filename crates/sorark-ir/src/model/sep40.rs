//! Stellar SEP-0040 price-feed oracle conformance checker.
use super::{ContractModule, TypeRef};
use crate::config::SorarkConfig;
use crate::diagnostic::{Confidence, Diagnostic, RuleCategory, Severity, SourceSpan};

pub fn check_sep40_conformance(module: &ContractModule, config: &SorarkConfig) -> Vec<Diagnostic> {
    if !config.is_rule_enabled("ARK-SEP-040") {
        return Vec::new();
    }
    let required = [
        ("base", vec![TypeRef::String], TypeRef::Void),
        ("assets", vec![], TypeRef::Vec(Box::new(TypeRef::String))),
        ("decimals", vec![], TypeRef::U32),
        ("resolution", vec![], TypeRef::U32),
        (
            "price",
            vec![TypeRef::String],
            TypeRef::Tuple(vec![TypeRef::I128, TypeRef::U64]),
        ),
        (
            "lastprice",
            vec![TypeRef::String],
            TypeRef::Tuple(vec![TypeRef::I128, TypeRef::U64]),
        ),
    ];
    let mut out = Vec::new();
    for (name, params, ret) in required {
        let Some(actual) = module.find_function(name) else {
            out.push(Diagnostic::builder("ARK-SEP-040", "Missing or Non-Conformant SEP-40 Price Feed Entrypoint", RuleCategory::AbiCompatibility, Severity::Error)
                .confidence(Confidence::High).message(format!("Contract `{}` is missing SEP-40 entrypoint `{name}`.", module.name))
                .help("Implement the SEP-0040 oracle interface with the exact parameter and return types.")
                .span(SourceSpan::new(module.origin.path(), 1, 1)).contract_item(name).build());
            continue;
        };
        let actual_params: Vec<_> = actual.params.iter().map(|p| &p.ty).collect();
        if actual_params != params.iter().collect::<Vec<_>>() || actual.return_type != ret {
            out.push(
                Diagnostic::builder(
                    "ARK-SEP-040",
                    "Missing or Non-Conformant SEP-40 Price Feed Entrypoint",
                    RuleCategory::AbiCompatibility,
                    Severity::Error,
                )
                .confidence(Confidence::High)
                .message(format!(
                    "Entrypoint `{name}` has a non-conformant SEP-40 signature."
                ))
                .help("Match the exact SEP-0040 signature for this entrypoint.")
                .maybe_span(SourceSpan::from_optional_file(
                    actual.file.as_deref(),
                    actual.line,
                ))
                .contract_item(name)
                .build(),
            );
        }
    }
    config.apply_severity_overrides(&mut out);
    out
}
