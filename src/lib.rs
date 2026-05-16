#![cfg_attr(not(feature = "std"), no_std)]

//! Dependency-free QA and conformance contracts for the Alani MVK.
//!
//! `alani-tests` owns cross-repository conformance metadata, fixture
//! descriptors, host-mode harness records, regression tracking, and release
//! gate summaries. Architectural dependencies remain represented as Cargo
//! metadata until their public APIs stabilize.

pub mod conformance;
pub mod fixtures;
pub mod harness;
pub mod regression;

pub use conformance::{
    CompatibilityLevel, ConformanceCase, ConformanceDescriptor, ConformanceDomain,
    ConformanceExpectation, ConformanceMatrix, ConformanceOutcome, ContractVersion, ExpectedStatus,
    MAX_CONFORMANCE_CASES, MAX_CONFORMANCE_LABEL_LEN,
};
pub use fixtures::{
    FixtureDescriptor, FixtureDigest, FixtureKind, FixtureRecord, FixtureScope, FixtureSet,
    FixtureState, FIXTURE_DIGEST_LEN, FIXTURE_SCHEMA_VERSION, MAX_FIXTURES, MAX_FIXTURE_LABEL_LEN,
};
pub use harness::{
    EvidenceRecord, ExecutionMode, GatePolicy, HarnessDescriptor, HarnessSummary, TestCase,
    TestGate, TestKind, TestPlan, TestResult, TestSeverity, TestStatus, MAX_EVIDENCE_RECORDS,
    MAX_TEST_CASES, MAX_TEST_LABEL_LEN,
};
pub use regression::{
    RegressionCase, RegressionDescriptor, RegressionSeverity, RegressionState, RegressionSuite,
    RegressionTrigger, MAX_REGRESSION_CASES, MAX_REGRESSION_LABEL_LEN,
};

/// Repository name.
pub const REPOSITORY: &str = "alani-tests";

/// Crate version.
pub const VERSION: &str = "0.1.0";

/// Public aliases for this repository.
pub const ALIASES: &[&str] = &["alani-conformance"];

/// Public module names exposed by this crate.
pub const MODULES: &[&str] = &["conformance", "fixtures", "harness", "regression"];

/// Feature bit for cross-repository conformance contracts.
pub const TESTS_FEATURE_CONFORMANCE: u64 = 1 << 0;
/// Feature bit for deterministic fixture metadata.
pub const TESTS_FEATURE_FIXTURES: u64 = 1 << 1;
/// Feature bit for host-mode harness execution records.
pub const TESTS_FEATURE_HARNESS: u64 = 1 << 2;
/// Feature bit for regression tracking.
pub const TESTS_FEATURE_REGRESSION: u64 = 1 << 3;
/// Feature bit for simulation and QEMU smoke coverage metadata.
pub const TESTS_FEATURE_SIMULATION: u64 = 1 << 4;
/// Feature bit for corpus validation metadata.
pub const TESTS_FEATURE_CORPUS_VALIDATION: u64 = 1 << 5;
/// Feature bit for fuzz/property test descriptors.
pub const TESTS_FEATURE_FUZZING: u64 = 1 << 6;
/// Feature bit for audit evidence and trace propagation.
pub const TESTS_FEATURE_AUDIT_TRACE: u64 = 1 << 7;

/// All test feature bits known by this crate version.
pub const TESTS_KNOWN_FEATURES: u64 = TESTS_FEATURE_CONFORMANCE
    | TESTS_FEATURE_FIXTURES
    | TESTS_FEATURE_HARNESS
    | TESTS_FEATURE_REGRESSION
    | TESTS_FEATURE_SIMULATION
    | TESTS_FEATURE_CORPUS_VALIDATION
    | TESTS_FEATURE_FUZZING
    | TESTS_FEATURE_AUDIT_TRACE;

/// Caller may read test metadata and evidence.
pub const TEST_RIGHT_READ: u64 = 1 << 0;
/// Caller may run host-mode test plans.
pub const TEST_RIGHT_RUN: u64 = 1 << 1;
/// Caller may manage fixture records.
pub const TEST_RIGHT_MANAGE_FIXTURES: u64 = 1 << 2;
/// Caller may manage conformance expectations.
pub const TEST_RIGHT_MANAGE_CONFORMANCE: u64 = 1 << 3;
/// Caller may manage regression cases.
pub const TEST_RIGHT_MANAGE_REGRESSIONS: u64 = 1 << 4;
/// Caller may record test evidence.
pub const TEST_RIGHT_RECORD_EVIDENCE: u64 = 1 << 5;
/// Caller may approve waivers.
pub const TEST_RIGHT_APPROVE_WAIVER: u64 = 1 << 6;
/// Caller may evaluate release gates.
pub const TEST_RIGHT_RELEASE_GATE: u64 = 1 << 7;
/// Caller may append audit evidence.
pub const TEST_RIGHT_AUDIT_APPEND: u64 = 1 << 8;
/// Caller has administrative QA authority.
pub const TEST_RIGHT_ADMIN: u64 = 1 << 9;

/// All test rights known by this crate version.
pub const TEST_KNOWN_RIGHTS: u64 = TEST_RIGHT_READ
    | TEST_RIGHT_RUN
    | TEST_RIGHT_MANAGE_FIXTURES
    | TEST_RIGHT_MANAGE_CONFORMANCE
    | TEST_RIGHT_MANAGE_REGRESSIONS
    | TEST_RIGHT_RECORD_EVIDENCE
    | TEST_RIGHT_APPROVE_WAIVER
    | TEST_RIGHT_RELEASE_GATE
    | TEST_RIGHT_AUDIT_APPEND
    | TEST_RIGHT_ADMIN;

/// Trace flag indicating sampled trace metadata.
pub const TRACE_FLAG_SAMPLED: u32 = 1 << 0;
/// Trace flag indicating debug metadata is enabled.
pub const TRACE_FLAG_DEBUG: u32 = 1 << 1;
/// Trace flag indicating a test crossed a repository boundary.
pub const TRACE_FLAG_REPO_BOUNDARY: u32 = 1 << 2;
/// Trace flag indicating release/audit evidence must be retained.
pub const TRACE_FLAG_AUDIT_REQUIRED: u32 = 1 << 3;

/// Trace flags known by this crate version.
pub const TRACE_KNOWN_FLAGS: u32 =
    TRACE_FLAG_SAMPLED | TRACE_FLAG_DEBUG | TRACE_FLAG_REPO_BOUNDARY | TRACE_FLAG_AUDIT_REQUIRED;

/// Result alias used by test validation and harness APIs.
pub type TestResultValue<T> = Result<T, TestError>;

/// Error taxonomy for conformance, fixtures, harnesses, and regressions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestError {
    /// Required field was omitted.
    MissingField,
    /// Bounded string metadata exceeded its documented limit.
    FieldTooLong,
    /// Stable label contained a disallowed character.
    InvalidLabel,
    /// Reserved flag, feature, right, or mode bits were supplied.
    ReservedBits,
    /// Caller lacks required QA authority.
    AccessDenied,
    /// Fixed-capacity collection has no remaining slots.
    CapacityExceeded,
    /// Duplicate record was supplied.
    Duplicate,
    /// Requested record could not be found.
    NotFound,
    /// Conformance metadata failed validation.
    InvalidConformance,
    /// Required compatibility expectation failed.
    CompatibilityFailure,
    /// Fixture metadata failed validation.
    InvalidFixture,
    /// Fixture digest failed validation.
    InvalidDigest,
    /// Harness plan, case, or gate failed validation.
    InvalidHarness,
    /// Test execution failed.
    TestFailed,
    /// Release or quality gate failed.
    GateFailed,
    /// Evidence is required for this operation.
    EvidenceRequired,
    /// Audit evidence is required for this operation.
    AuditRequired,
    /// Regression metadata failed validation.
    InvalidRegression,
    /// Open regression blocks the requested gate.
    RegressionOpen,
    /// State transition is not allowed.
    InvalidState,
    /// Trace context was malformed.
    InvalidTrace,
    /// Redaction state is incompatible with data classification.
    InvalidRedaction,
    /// Internal invariant failed.
    Internal,
}

impl TestError {
    /// Stable reason label for diagnostics and tests.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::MissingField => "missing_field",
            Self::FieldTooLong => "field_too_long",
            Self::InvalidLabel => "invalid_label",
            Self::ReservedBits => "reserved_bits",
            Self::AccessDenied => "access_denied",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::Duplicate => "duplicate",
            Self::NotFound => "not_found",
            Self::InvalidConformance => "invalid_conformance",
            Self::CompatibilityFailure => "compatibility_failure",
            Self::InvalidFixture => "invalid_fixture",
            Self::InvalidDigest => "invalid_digest",
            Self::InvalidHarness => "invalid_harness",
            Self::TestFailed => "test_failed",
            Self::GateFailed => "gate_failed",
            Self::EvidenceRequired => "evidence_required",
            Self::AuditRequired => "audit_required",
            Self::InvalidRegression => "invalid_regression",
            Self::RegressionOpen => "regression_open",
            Self::InvalidState => "invalid_state",
            Self::InvalidTrace => "invalid_trace",
            Self::InvalidRedaction => "invalid_redaction",
            Self::Internal => "internal",
        }
    }

    /// Returns `true` when this error represents a fail-closed QA boundary.
    pub const fn is_security_relevant(self) -> bool {
        matches!(
            self,
            Self::ReservedBits
                | Self::AccessDenied
                | Self::CompatibilityFailure
                | Self::GateFailed
                | Self::EvidenceRequired
                | Self::AuditRequired
                | Self::RegressionOpen
                | Self::InvalidTrace
                | Self::InvalidRedaction
        )
    }
}

/// QA capability bitset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestRights(pub u64);

impl TestRights {
    /// Empty rights set.
    pub const EMPTY: Self = Self(0);
    /// Read test metadata and evidence.
    pub const READ: Self = Self(TEST_RIGHT_READ);
    /// Run test plans.
    pub const RUN: Self = Self(TEST_RIGHT_RUN);
    /// Manage fixtures.
    pub const MANAGE_FIXTURES: Self = Self(TEST_RIGHT_MANAGE_FIXTURES);
    /// Manage conformance expectations.
    pub const MANAGE_CONFORMANCE: Self = Self(TEST_RIGHT_MANAGE_CONFORMANCE);
    /// Manage regression cases.
    pub const MANAGE_REGRESSIONS: Self = Self(TEST_RIGHT_MANAGE_REGRESSIONS);
    /// Record evidence.
    pub const RECORD_EVIDENCE: Self = Self(TEST_RIGHT_RECORD_EVIDENCE);
    /// Approve waivers.
    pub const APPROVE_WAIVER: Self = Self(TEST_RIGHT_APPROVE_WAIVER);
    /// Evaluate release gates.
    pub const RELEASE_GATE: Self = Self(TEST_RIGHT_RELEASE_GATE);
    /// Append audit evidence.
    pub const AUDIT_APPEND: Self = Self(TEST_RIGHT_AUDIT_APPEND);
    /// Administrative authority.
    pub const ADMIN: Self = Self(TEST_RIGHT_ADMIN);

    /// Creates rights from raw bits.
    pub const fn from_bits(bits: u64) -> TestResultValue<Self> {
        if bits & !TEST_KNOWN_RIGHTS != 0 {
            return Err(TestError::ReservedBits);
        }
        Ok(Self(bits))
    }

    /// Returns raw bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` when all required rights are present.
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Combines two rights sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Requires a rights set.
    pub const fn require(self, required: Self) -> TestResultValue<()> {
        if self.0 & !TEST_KNOWN_RIGHTS != 0 {
            return Err(TestError::ReservedBits);
        }
        if !self.contains(required) {
            return Err(TestError::AccessDenied);
        }
        Ok(())
    }
}

/// Data sensitivity classification for QA metadata and evidence.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DataClass {
    /// Public metadata or evidence.
    Public = 0,
    /// Operational metadata suitable for trusted operators.
    Operational = 1,
    /// Sensitive metadata requiring redaction before export.
    Sensitive = 2,
    /// Secret metadata that must not be exported raw.
    Secret = 3,
}

impl DataClass {
    /// Stable data-class label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::Sensitive => "sensitive",
            Self::Secret => "secret",
        }
    }

    /// Returns `true` when broad export requires redaction.
    pub const fn requires_redaction(self) -> bool {
        matches!(self, Self::Sensitive | Self::Secret)
    }
}

/// Redaction state for QA diagnostics and evidence.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedactionState {
    /// Public fields only.
    Public = 0,
    /// Operational metadata only.
    Operational = 1,
    /// Sensitive fields were redacted.
    SensitiveRedacted = 2,
    /// Secret fields were redacted.
    SecretRedacted = 3,
    /// Sensitive or secret fields remain present.
    Unredacted = 4,
}

impl RedactionState {
    /// Stable redaction label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::SensitiveRedacted => "sensitive_redacted",
            Self::SecretRedacted => "secret_redacted",
            Self::Unredacted => "unredacted",
        }
    }

    /// Returns `true` when this redaction state satisfies the data class.
    pub const fn satisfies(self, data_class: DataClass) -> bool {
        match data_class {
            DataClass::Public | DataClass::Operational => true,
            DataClass::Sensitive => {
                matches!(self, Self::SensitiveRedacted | Self::SecretRedacted)
            }
            DataClass::Secret => matches!(self, Self::SecretRedacted),
        }
    }
}

/// Validates data-class and redaction metadata.
pub const fn validate_redaction(
    data_class: DataClass,
    redaction: RedactionState,
) -> TestResultValue<()> {
    if !redaction.satisfies(data_class) {
        return Err(TestError::InvalidRedaction);
    }
    Ok(())
}

/// Stable trace context copied from observability/syscall layers when present.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TraceContext {
    /// Trace identifier shared across component boundaries.
    pub trace_id: u64,
    /// Current span identifier.
    pub span_id: u64,
    /// Parent span identifier.
    pub parent_span_id: u64,
    /// Trace flags.
    pub flags: u32,
}

impl TraceContext {
    /// Empty trace context used when no trace is available.
    pub const EMPTY: Self = Self {
        trace_id: 0,
        span_id: 0,
        parent_span_id: 0,
        flags: 0,
    };

    /// Creates a root trace context.
    pub const fn root(trace_id: u64, span_id: u64) -> Self {
        Self {
            trace_id,
            span_id,
            parent_span_id: 0,
            flags: TRACE_FLAG_SAMPLED | TRACE_FLAG_REPO_BOUNDARY,
        }
    }

    /// Creates a child trace context.
    pub const fn child(self, span_id: u64) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id,
            parent_span_id: self.span_id,
            flags: self.flags,
        }
    }

    /// Sets trace flags.
    pub const fn with_flags(mut self, flags: u32) -> Self {
        self.flags = flags;
        self
    }

    /// Returns `true` when any trace identifier is present.
    pub const fn is_present(self) -> bool {
        self.trace_id != 0 || self.span_id != 0 || self.parent_span_id != 0
    }

    /// Returns `true` when all requested flags are set.
    pub const fn has_flags(self, flags: u32) -> bool {
        self.flags & flags == flags
    }

    /// Validates trace metadata.
    pub const fn validate(self) -> TestResultValue<()> {
        if self.flags & !TRACE_KNOWN_FLAGS != 0 {
            return Err(TestError::ReservedBits);
        }
        if !self.is_present() {
            return Ok(());
        }
        if self.trace_id == 0 || self.span_id == 0 {
            return Err(TestError::InvalidTrace);
        }
        if self.parent_span_id != 0 && self.parent_span_id == self.span_id {
            return Err(TestError::InvalidTrace);
        }
        Ok(())
    }
}

/// Implementation maturity marker for generated repository metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentStatus {
    /// API is present as a draft skeleton.
    Draft,
    /// API is implemented enough for host-mode experimentation.
    Experimental,
    /// API is compatible and stable.
    Stable,
}

/// Stable component identity record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentInfo {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Current implementation status.
    pub status: ComponentStatus,
}

/// Returns stable component identity metadata.
pub const fn component_info() -> ComponentInfo {
    ComponentInfo {
        repository: REPOSITORY,
        version: VERSION,
        status: ComponentStatus::Experimental,
    }
}

/// Returns the repository name.
pub const fn repository_name() -> &'static str {
    REPOSITORY
}

/// Returns public module names.
pub fn module_names() -> &'static [&'static str] {
    MODULES
}

/// Returns public repository aliases.
pub fn aliases() -> &'static [&'static str] {
    ALIASES
}

/// Compact root view of the test crate contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestCatalog {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Feature bitmap.
    pub features: u64,
    /// Known QA rights.
    pub known_rights: u64,
    /// Maximum conformance cases in default matrices.
    pub max_conformance_cases: usize,
    /// Maximum fixtures in default stores.
    pub max_fixtures: usize,
    /// Maximum test cases in default plans.
    pub max_test_cases: usize,
    /// Maximum regression cases in default suites.
    pub max_regression_cases: usize,
}

impl TestCatalog {
    /// Current test catalog.
    pub const CURRENT: Self = Self {
        repository: REPOSITORY,
        version: VERSION,
        features: TESTS_KNOWN_FEATURES,
        known_rights: TEST_KNOWN_RIGHTS,
        max_conformance_cases: MAX_CONFORMANCE_CASES,
        max_fixtures: MAX_FIXTURES,
        max_test_cases: MAX_TEST_CASES,
        max_regression_cases: MAX_REGRESSION_CASES,
    };

    /// Returns the current catalog.
    pub const fn current() -> Self {
        Self::CURRENT
    }

    /// Validates catalog metadata.
    pub fn validate(self) -> TestResultValue<()> {
        if self.repository.is_empty() || self.version.is_empty() {
            return Err(TestError::MissingField);
        }
        if self.features & !TESTS_KNOWN_FEATURES != 0 || self.known_rights & !TEST_KNOWN_RIGHTS != 0
        {
            return Err(TestError::ReservedBits);
        }
        if self.max_conformance_cases == 0
            || self.max_fixtures == 0
            || self.max_test_cases == 0
            || self.max_regression_cases == 0
        {
            return Err(TestError::InvalidHarness);
        }
        Ok(())
    }
}

/// Current test catalog.
pub const TEST_CATALOG: TestCatalog = TestCatalog::CURRENT;

/// Returns the current test catalog.
pub const fn test_catalog() -> TestCatalog {
    TestCatalog::CURRENT
}

/// Backwards-friendly alias for the current test catalog.
pub const fn tests_catalog() -> TestCatalog {
    TestCatalog::CURRENT
}

/// Validates a stable label used in public descriptors.
pub fn validate_test_label(label: &str, max_len: usize) -> TestResultValue<()> {
    if label.is_empty() {
        return Err(TestError::MissingField);
    }
    if label.len() > max_len {
        return Err(TestError::FieldTooLong);
    }
    for byte in label.as_bytes() {
        if !matches!(
            *byte,
            b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'.'
                | b':'
                | b'/'
                | b'@'
        ) {
            return Err(TestError::InvalidLabel);
        }
    }
    Ok(())
}
