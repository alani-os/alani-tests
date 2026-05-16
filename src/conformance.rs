//! Cross-repository conformance contracts and compatibility matrices.

use crate::{
    validate_redaction, validate_test_label, DataClass, RedactionState, TestError, TestResultValue,
    TestRights, TraceContext,
};

/// Maximum conformance case count for default matrices.
pub const MAX_CONFORMANCE_CASES: usize = 256;
/// Maximum conformance label length.
pub const MAX_CONFORMANCE_LABEL_LEN: usize = 128;

/// Module boundary descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceDescriptor<'a> {
    /// Human-readable descriptor name.
    pub name: &'a str,
    /// Descriptor version.
    pub version: u32,
}

impl<'a> ConformanceDescriptor<'a> {
    /// Creates a conformance descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }

    /// Validates descriptor metadata.
    pub fn validate(&self) -> TestResultValue<()> {
        validate_test_label(self.name, MAX_CONFORMANCE_LABEL_LEN)?;
        if self.version == 0 {
            return Err(TestError::InvalidConformance);
        }
        Ok(())
    }
}

/// Version record for a public contract under test.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractVersion<'a> {
    /// Contract or schema label.
    pub contract: &'a str,
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
    /// Patch version.
    pub patch: u16,
}

impl<'a> ContractVersion<'a> {
    /// Creates a contract version.
    pub const fn new(contract: &'a str, major: u16, minor: u16, patch: u16) -> Self {
        Self {
            contract,
            major,
            minor,
            patch,
        }
    }

    /// Validates version metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.contract, MAX_CONFORMANCE_LABEL_LEN)?;
        if self.major == 0 {
            return Err(TestError::InvalidConformance);
        }
        Ok(())
    }
}

/// Cross-repository conformance domain.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConformanceDomain {
    /// ABI, syscall, handle, and status contracts.
    Abi = 0,
    /// Protocol schemas and message envelopes.
    Protocol = 1,
    /// IPC channels, ports, queues, and routing.
    Ipc = 2,
    /// Filesystem public contracts.
    Filesystem = 3,
    /// Simulator and QEMU smoke contracts.
    Simulation = 4,
    /// Corpus schema and sample validation.
    Corpus = 5,
    /// Policy evaluation contracts.
    Policy = 6,
    /// Cross-repository behavior spanning multiple domains.
    CrossRepository = 7,
}

impl ConformanceDomain {
    /// Stable domain label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Abi => "abi",
            Self::Protocol => "protocol",
            Self::Ipc => "ipc",
            Self::Filesystem => "filesystem",
            Self::Simulation => "simulation",
            Self::Corpus => "corpus",
            Self::Policy => "policy",
            Self::CrossRepository => "cross_repository",
        }
    }
}

/// Compatibility level observed or required for a contract.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CompatibilityLevel {
    /// Contract is not implemented or not supported.
    Unsupported = 0,
    /// Contract is experimental but usable in host tests.
    Experimental = 1,
    /// Contract is compatible with the expected version.
    Compatible = 2,
    /// Contract is stable for the current MVK release line.
    Stable = 3,
}

impl CompatibilityLevel {
    /// Stable compatibility label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Experimental => "experimental",
            Self::Compatible => "compatible",
            Self::Stable => "stable",
        }
    }
}

/// Expected result category for a conformance case.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpectedStatus {
    /// Case is expected to pass.
    Pass = 0,
    /// Case is expected to fail closed.
    FailClosed = 1,
    /// Case is expected to emit a warning.
    Warn = 2,
    /// Case is intentionally skipped.
    Skip = 3,
}

impl ExpectedStatus {
    /// Stable expected-status label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::FailClosed => "fail_closed",
            Self::Warn => "warn",
            Self::Skip => "skip",
        }
    }
}

/// Conformance expectation for one public contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceExpectation {
    /// Minimum required compatibility level.
    pub min_compatibility: CompatibilityLevel,
    /// Whether negative tests must be present.
    pub require_negative_tests: bool,
    /// Whether trace context must be propagated.
    pub require_trace: bool,
    /// Whether audit evidence must be present.
    pub require_audit: bool,
    /// Whether the tested public API must be documented.
    pub require_documented_api: bool,
}

impl ConformanceExpectation {
    /// MVK baseline expectation.
    pub const MVK: Self = Self {
        min_compatibility: CompatibilityLevel::Experimental,
        require_negative_tests: true,
        require_trace: true,
        require_audit: true,
        require_documented_api: true,
    };

    /// Lightweight host-mode smoke expectation.
    pub const SMOKE: Self = Self {
        min_compatibility: CompatibilityLevel::Experimental,
        require_negative_tests: false,
        require_trace: false,
        require_audit: false,
        require_documented_api: true,
    };
}

/// Outcome supplied by a conformance runner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceOutcome<'a> {
    /// Case identifier.
    pub case_id: &'a str,
    /// Observed compatibility level.
    pub compatibility: CompatibilityLevel,
    /// Observed status.
    pub status: ExpectedStatus,
    /// Whether negative coverage was observed.
    pub negative_tests_present: bool,
    /// Whether trace propagation was observed.
    pub trace_present: bool,
    /// Whether audit evidence was observed.
    pub audit_present: bool,
    /// Whether the API was documented.
    pub documented_api: bool,
}

impl<'a> ConformanceOutcome<'a> {
    /// Creates an outcome for a case.
    pub const fn new(
        case_id: &'a str,
        compatibility: CompatibilityLevel,
        status: ExpectedStatus,
    ) -> Self {
        Self {
            case_id,
            compatibility,
            status,
            negative_tests_present: false,
            trace_present: false,
            audit_present: false,
            documented_api: false,
        }
    }

    /// Marks evidence booleans.
    pub const fn with_evidence(
        mut self,
        negative_tests_present: bool,
        trace_present: bool,
        audit_present: bool,
        documented_api: bool,
    ) -> Self {
        self.negative_tests_present = negative_tests_present;
        self.trace_present = trace_present;
        self.audit_present = audit_present;
        self.documented_api = documented_api;
        self
    }
}

/// One conformance case for a public cross-repository contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceCase<'a> {
    /// Case identifier.
    pub id: &'a str,
    /// Owning repository under test.
    pub repository: &'a str,
    /// Dependency or peer repository being exercised.
    pub dependency: &'a str,
    /// Conformance domain.
    pub domain: ConformanceDomain,
    /// Public contract version under test.
    pub version: ContractVersion<'a>,
    /// Expected conformance behavior.
    pub expectation: ConformanceExpectation,
    /// Expected result category.
    pub expected_status: ExpectedStatus,
    /// Data classification for diagnostics.
    pub data_class: DataClass,
    /// Redaction state for diagnostics.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> ConformanceCase<'a> {
    /// Creates a conformance case.
    pub const fn new(
        id: &'a str,
        repository: &'a str,
        dependency: &'a str,
        domain: ConformanceDomain,
        version: ContractVersion<'a>,
    ) -> Self {
        Self {
            id,
            repository,
            dependency,
            domain,
            version,
            expectation: ConformanceExpectation::MVK,
            expected_status: ExpectedStatus::Pass,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets expectation metadata.
    pub const fn with_expectation(mut self, expectation: ConformanceExpectation) -> Self {
        self.expectation = expectation;
        self
    }

    /// Sets expected status.
    pub const fn with_expected_status(mut self, expected_status: ExpectedStatus) -> Self {
        self.expected_status = expected_status;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Returns `true` when adding or evaluating this case requires audit evidence.
    pub const fn audit_required(self) -> bool {
        self.expectation.require_audit || self.trace.has_flags(crate::TRACE_FLAG_AUDIT_REQUIRED)
    }

    /// Validates case metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.id, MAX_CONFORMANCE_LABEL_LEN)?;
        validate_test_label(self.repository, MAX_CONFORMANCE_LABEL_LEN)?;
        validate_test_label(self.dependency, MAX_CONFORMANCE_LABEL_LEN)?;
        self.version.validate()?;
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()?;
        if self.expectation.require_trace && !self.trace.is_present() {
            return Err(TestError::InvalidTrace);
        }
        if self.expected_status == ExpectedStatus::Skip
            && self.expectation.min_compatibility >= CompatibilityLevel::Compatible
        {
            return Err(TestError::InvalidConformance);
        }
        Ok(())
    }

    /// Evaluates an observed outcome against this case.
    pub fn evaluate(self, outcome: ConformanceOutcome<'_>) -> TestResultValue<()> {
        self.validate()?;
        validate_test_label(outcome.case_id, MAX_CONFORMANCE_LABEL_LEN)?;
        if outcome.case_id != self.id {
            return Err(TestError::InvalidConformance);
        }
        if outcome.status != self.expected_status {
            return Err(TestError::CompatibilityFailure);
        }
        if outcome.compatibility < self.expectation.min_compatibility {
            return Err(TestError::CompatibilityFailure);
        }
        if self.expectation.require_negative_tests && !outcome.negative_tests_present {
            return Err(TestError::CompatibilityFailure);
        }
        if self.expectation.require_trace && !outcome.trace_present {
            return Err(TestError::CompatibilityFailure);
        }
        if self.expectation.require_audit && !outcome.audit_present {
            return Err(TestError::AuditRequired);
        }
        if self.expectation.require_documented_api && !outcome.documented_api {
            return Err(TestError::CompatibilityFailure);
        }
        Ok(())
    }
}

/// Fixed-capacity conformance matrix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceMatrix<'a, const N: usize> {
    /// Matrix descriptor.
    pub descriptor: ConformanceDescriptor<'a>,
    cases: [Option<ConformanceCase<'a>>; N],
    len: usize,
}

impl<'a, const N: usize> ConformanceMatrix<'a, N> {
    /// Creates an empty matrix.
    pub fn new(descriptor: ConformanceDescriptor<'a>) -> Self {
        Self {
            descriptor,
            cases: [None; N],
            len: 0,
        }
    }

    /// Returns number of cases.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no cases are present.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns matrix capacity.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns a case by slot.
    pub const fn case_at(&self, index: usize) -> Option<ConformanceCase<'a>> {
        if index >= N {
            return None;
        }
        self.cases[index]
    }

    /// Finds a case by identifier.
    pub fn find(&self, id: &str) -> Option<ConformanceCase<'a>> {
        let mut index = 0;
        while index < N {
            if let Some(case) = self.cases[index] {
                if case.id == id {
                    return Some(case);
                }
            }
            index += 1;
        }
        None
    }

    /// Adds a case to the matrix.
    pub fn add_case(
        &mut self,
        rights: TestRights,
        case: ConformanceCase<'a>,
    ) -> TestResultValue<()> {
        self.descriptor.validate()?;
        case.validate()?;
        rights.require(TestRights::MANAGE_CONFORMANCE)?;
        if case.audit_required() && !rights.contains(TestRights::AUDIT_APPEND) {
            return Err(TestError::AuditRequired);
        }
        if self.len >= N {
            return Err(TestError::CapacityExceeded);
        }
        let mut index = 0;
        while index < N {
            if let Some(existing) = self.cases[index] {
                if existing.id == case.id {
                    return Err(TestError::Duplicate);
                }
            }
            index += 1;
        }
        let mut slot = 0;
        while slot < N {
            if self.cases[slot].is_none() {
                self.cases[slot] = Some(case);
                self.len += 1;
                return Ok(());
            }
            slot += 1;
        }
        Err(TestError::CapacityExceeded)
    }

    /// Evaluates an outcome against a matrix case.
    pub fn evaluate(&self, outcome: ConformanceOutcome<'_>) -> TestResultValue<()> {
        let Some(case) = self.find(outcome.case_id) else {
            return Err(TestError::NotFound);
        };
        case.evaluate(outcome)
    }
}

impl<'a, const N: usize> Default for ConformanceMatrix<'a, N> {
    fn default() -> Self {
        Self::new(ConformanceDescriptor::new("default-conformance", 1))
    }
}
