//! Host-mode harness plans, evidence records, summaries, and release gates.

use crate::{
    validate_redaction, validate_test_label, DataClass, RedactionState, TestError, TestResultValue,
    TestRights, TraceContext,
};

/// Maximum test cases represented by a default plan.
pub const MAX_TEST_CASES: usize = 512;
/// Maximum evidence records represented by a default plan.
pub const MAX_EVIDENCE_RECORDS: usize = 512;
/// Maximum test label length.
pub const MAX_TEST_LABEL_LEN: usize = 128;
/// Fixed evidence digest length.
pub const EVIDENCE_DIGEST_LEN: usize = 32;

/// Module boundary descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HarnessDescriptor<'a> {
    /// Human-readable descriptor name.
    pub name: &'a str,
    /// Descriptor version.
    pub version: u32,
}

impl<'a> HarnessDescriptor<'a> {
    /// Creates a harness descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }

    /// Validates descriptor metadata.
    pub fn validate(&self) -> TestResultValue<()> {
        validate_test_label(self.name, MAX_TEST_LABEL_LEN)?;
        if self.version == 0 {
            return Err(TestError::InvalidHarness);
        }
        Ok(())
    }
}

/// Test case kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestKind {
    /// Unit test.
    Unit = 0,
    /// Integration test.
    Integration = 1,
    /// End-to-end test.
    EndToEnd = 2,
    /// Simulation test.
    Simulation = 3,
    /// QEMU smoke test.
    QemuSmoke = 4,
    /// Corpus validation test.
    CorpusValidation = 5,
    /// Fuzz or property test.
    Fuzz = 6,
    /// Regression test.
    Regression = 7,
    /// Release-gate test.
    ReleaseGate = 8,
}

impl TestKind {
    /// Stable kind label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Integration => "integration",
            Self::EndToEnd => "end_to_end",
            Self::Simulation => "simulation",
            Self::QemuSmoke => "qemu_smoke",
            Self::CorpusValidation => "corpus_validation",
            Self::Fuzz => "fuzz",
            Self::Regression => "regression",
            Self::ReleaseGate => "release_gate",
        }
    }
}

/// Test severity used by release gates.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum TestSeverity {
    /// Informational coverage.
    Info = 0,
    /// Minor issue.
    Minor = 1,
    /// Major issue.
    Major = 2,
    /// Critical issue.
    Critical = 3,
    /// Release blocker.
    Blocker = 4,
}

impl TestSeverity {
    /// Returns `true` when a failure should block an MVK gate.
    pub const fn blocks_release(self) -> bool {
        matches!(self, Self::Critical | Self::Blocker)
    }
}

/// Harness execution environment.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionMode {
    /// Host-mode execution.
    Host = 0,
    /// Deterministic simulator execution.
    Simulated = 1,
    /// QEMU execution.
    Qemu = 2,
    /// Hardware execution.
    Hardware = 3,
    /// Corpus-only validation.
    Corpus = 4,
}

impl ExecutionMode {
    /// Stable execution-mode label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Simulated => "simulated",
            Self::Qemu => "qemu",
            Self::Hardware => "hardware",
            Self::Corpus => "corpus",
        }
    }
}

/// Test execution status.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestStatus {
    /// Case has not run.
    NotRun = 0,
    /// Case passed.
    Passed = 1,
    /// Case failed.
    Failed = 2,
    /// Case was skipped.
    Skipped = 3,
    /// Case was waived by an authorized reviewer.
    Waived = 4,
    /// Case was blocked by an unmet prerequisite.
    Blocked = 5,
}

impl TestStatus {
    /// Stable status label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Waived => "waived",
            Self::Blocked => "blocked",
        }
    }

    /// Returns `true` when this status counts as a passing gate outcome.
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Passed | Self::Waived)
    }
}

/// Release or quality gate policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GatePolicy {
    /// Maximum tolerated failed cases.
    pub max_failures: u32,
    /// Whether skipped cases are allowed.
    pub allow_skips: bool,
    /// Whether waivers are allowed.
    pub allow_waivers: bool,
    /// Whether at least one evidence record is required.
    pub require_evidence: bool,
    /// Whether audit evidence is required.
    pub require_audit: bool,
}

impl GatePolicy {
    /// Strict release-gate policy.
    pub const STRICT: Self = Self {
        max_failures: 0,
        allow_skips: false,
        allow_waivers: false,
        require_evidence: true,
        require_audit: true,
    };

    /// Host smoke policy.
    pub const HOST_SMOKE: Self = Self {
        max_failures: 0,
        allow_skips: true,
        allow_waivers: false,
        require_evidence: false,
        require_audit: false,
    };
}

/// Test gate descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestGate<'a> {
    /// Gate label.
    pub name: &'a str,
    /// Policy.
    pub policy: GatePolicy,
    /// Minimum required cases.
    pub min_cases: u32,
    /// Required test kind for this gate, when specified.
    pub required_kind: Option<TestKind>,
}

impl<'a> TestGate<'a> {
    /// Creates a test gate.
    pub const fn new(name: &'a str, policy: GatePolicy) -> Self {
        Self {
            name,
            policy,
            min_cases: 1,
            required_kind: None,
        }
    }

    /// Sets minimum case count.
    pub const fn with_min_cases(mut self, min_cases: u32) -> Self {
        self.min_cases = min_cases;
        self
    }

    /// Sets required test kind.
    pub const fn with_required_kind(mut self, required_kind: TestKind) -> Self {
        self.required_kind = Some(required_kind);
        self
    }

    /// Validates gate metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.name, MAX_TEST_LABEL_LEN)?;
        if self.min_cases == 0 {
            return Err(TestError::InvalidHarness);
        }
        Ok(())
    }

    /// Evaluates a summary under this gate.
    pub const fn evaluate(self, summary: HarnessSummary) -> TestResultValue<()> {
        if summary.total < self.min_cases {
            return Err(TestError::GateFailed);
        }
        if summary.failed > self.policy.max_failures {
            return Err(TestError::GateFailed);
        }
        if !self.policy.allow_skips && summary.skipped > 0 {
            return Err(TestError::GateFailed);
        }
        if !self.policy.allow_waivers && summary.waived > 0 {
            return Err(TestError::GateFailed);
        }
        if self.policy.require_evidence && summary.evidence_count == 0 {
            return Err(TestError::EvidenceRequired);
        }
        if self.policy.require_audit && summary.audit_evidence_count == 0 {
            return Err(TestError::AuditRequired);
        }
        Ok(())
    }
}

/// One test case in a harness plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestCase<'a> {
    /// Case identifier.
    pub id: &'a str,
    /// Requirement identifier covered by this case.
    pub requirement: &'a str,
    /// Test kind.
    pub kind: TestKind,
    /// Severity.
    pub severity: TestSeverity,
    /// Execution mode.
    pub mode: ExecutionMode,
    /// Expected status.
    pub expected_status: TestStatus,
    /// Whether a fixture is required.
    pub requires_fixture: bool,
    /// Whether evidence is required.
    pub requires_evidence: bool,
    /// Data classification.
    pub data_class: DataClass,
    /// Redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> TestCase<'a> {
    /// Creates a test case.
    pub const fn new(id: &'a str, requirement: &'a str, kind: TestKind) -> Self {
        Self {
            id,
            requirement,
            kind,
            severity: TestSeverity::Major,
            mode: ExecutionMode::Host,
            expected_status: TestStatus::Passed,
            requires_fixture: false,
            requires_evidence: true,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets severity.
    pub const fn with_severity(mut self, severity: TestSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Sets execution mode.
    pub const fn with_mode(mut self, mode: ExecutionMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Returns `true` when case metadata requires audit evidence.
    pub const fn audit_required(self) -> bool {
        self.severity.blocks_release()
            || self.trace.has_flags(crate::TRACE_FLAG_AUDIT_REQUIRED)
            || matches!(self.kind, TestKind::ReleaseGate | TestKind::Regression)
    }

    /// Validates case metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.id, MAX_TEST_LABEL_LEN)?;
        validate_test_label(self.requirement, MAX_TEST_LABEL_LEN)?;
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()?;
        if matches!(self.kind, TestKind::QemuSmoke) && !matches!(self.mode, ExecutionMode::Qemu) {
            return Err(TestError::InvalidHarness);
        }
        if matches!(self.kind, TestKind::CorpusValidation) && !self.requires_fixture {
            return Err(TestError::InvalidHarness);
        }
        Ok(())
    }
}

/// Evidence artifact record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceRecord<'a> {
    /// Evidence identifier.
    pub id: &'a str,
    /// Case identifier.
    pub case_id: &'a str,
    /// Artifact label, path, or URI.
    pub artifact: &'a str,
    /// Artifact byte length.
    pub byte_len: u64,
    /// Artifact digest.
    pub digest: [u8; EVIDENCE_DIGEST_LEN],
    /// Whether this evidence is audit-preserving.
    pub audit_evidence: bool,
    /// Data classification.
    pub data_class: DataClass,
    /// Redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> EvidenceRecord<'a> {
    /// Creates evidence metadata.
    pub const fn new(
        id: &'a str,
        case_id: &'a str,
        artifact: &'a str,
        byte_len: u64,
        digest: [u8; EVIDENCE_DIGEST_LEN],
    ) -> Self {
        Self {
            id,
            case_id,
            artifact,
            byte_len,
            digest,
            audit_evidence: false,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Marks evidence as audit-preserving.
    pub const fn audit_evidence(mut self, audit_evidence: bool) -> Self {
        self.audit_evidence = audit_evidence;
        self
    }

    /// Validates evidence metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.id, MAX_TEST_LABEL_LEN)?;
        validate_test_label(self.case_id, MAX_TEST_LABEL_LEN)?;
        validate_test_label(self.artifact, MAX_TEST_LABEL_LEN)?;
        if self.byte_len == 0 || self.digest.iter().all(|byte| *byte == 0) {
            return Err(TestError::EvidenceRequired);
        }
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }
}

/// Test case execution result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestResult<'a> {
    /// Case identifier.
    pub case_id: &'a str,
    /// Status.
    pub status: TestStatus,
    /// Duration in nanoseconds.
    pub duration_ns: u64,
    /// Assertion count.
    pub assertions: u32,
    /// Failure count.
    pub failures: u32,
    /// Evidence records attached to this result.
    pub evidence_count: u32,
    /// Audit evidence records attached to this result.
    pub audit_evidence_count: u32,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> TestResult<'a> {
    /// Creates a passing test result.
    pub const fn passed(case_id: &'a str, assertions: u32, duration_ns: u64) -> Self {
        Self {
            case_id,
            status: TestStatus::Passed,
            duration_ns,
            assertions,
            failures: 0,
            evidence_count: 0,
            audit_evidence_count: 0,
            trace: TraceContext::EMPTY,
        }
    }

    /// Creates a failing test result.
    pub const fn failed(case_id: &'a str, failures: u32, duration_ns: u64) -> Self {
        Self {
            case_id,
            status: TestStatus::Failed,
            duration_ns,
            assertions: 0,
            failures,
            evidence_count: 0,
            audit_evidence_count: 0,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets evidence counters.
    pub const fn with_evidence(mut self, evidence_count: u32, audit_evidence_count: u32) -> Self {
        self.evidence_count = evidence_count;
        self.audit_evidence_count = audit_evidence_count;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Validates result metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.case_id, MAX_TEST_LABEL_LEN)?;
        self.trace.validate()?;
        if matches!(self.status, TestStatus::Passed) && self.failures != 0 {
            return Err(TestError::InvalidHarness);
        }
        if matches!(self.status, TestStatus::Failed) && self.failures == 0 {
            return Err(TestError::TestFailed);
        }
        Ok(())
    }
}

/// Summary of a harness execution.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HarnessSummary {
    /// Total results.
    pub total: u32,
    /// Passed results.
    pub passed: u32,
    /// Failed results.
    pub failed: u32,
    /// Skipped results.
    pub skipped: u32,
    /// Waived results.
    pub waived: u32,
    /// Blocked results.
    pub blocked: u32,
    /// Evidence records.
    pub evidence_count: u32,
    /// Audit evidence records.
    pub audit_evidence_count: u32,
}

impl HarnessSummary {
    /// Adds one result to the summary.
    pub const fn record(mut self, result: TestResult<'_>) -> Self {
        self.total += 1;
        match result.status {
            TestStatus::Passed => self.passed += 1,
            TestStatus::Failed => self.failed += 1,
            TestStatus::Skipped => self.skipped += 1,
            TestStatus::Waived => self.waived += 1,
            TestStatus::Blocked => self.blocked += 1,
            TestStatus::NotRun => {}
        }
        self.evidence_count += result.evidence_count;
        self.audit_evidence_count += result.audit_evidence_count;
        self
    }

    /// Returns `true` when no failures or blockers are present.
    pub const fn is_green(self) -> bool {
        self.failed == 0 && self.blocked == 0
    }
}

/// Fixed-capacity test plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestPlan<'a, const C: usize, const E: usize> {
    /// Harness descriptor.
    pub descriptor: HarnessDescriptor<'a>,
    /// Gate policy.
    pub gate: TestGate<'a>,
    cases: [Option<TestCase<'a>>; C],
    evidence: [Option<EvidenceRecord<'a>>; E],
    case_len: usize,
    evidence_len: usize,
}

impl<'a, const C: usize, const E: usize> TestPlan<'a, C, E> {
    /// Creates an empty test plan.
    pub fn new(descriptor: HarnessDescriptor<'a>, gate: TestGate<'a>) -> Self {
        Self {
            descriptor,
            gate,
            cases: [None; C],
            evidence: [None; E],
            case_len: 0,
            evidence_len: 0,
        }
    }

    /// Returns number of test cases.
    pub const fn case_len(&self) -> usize {
        self.case_len
    }

    /// Returns number of evidence records.
    pub const fn evidence_len(&self) -> usize {
        self.evidence_len
    }

    /// Adds a test case.
    pub fn add_case(&mut self, rights: TestRights, case: TestCase<'a>) -> TestResultValue<()> {
        self.descriptor.validate()?;
        self.gate.validate()?;
        case.validate()?;
        rights.require(TestRights::RUN)?;
        if case.audit_required() && !rights.contains(TestRights::AUDIT_APPEND) {
            return Err(TestError::AuditRequired);
        }
        if self.case_len >= C {
            return Err(TestError::CapacityExceeded);
        }
        let mut index = 0;
        while index < C {
            if let Some(existing) = self.cases[index] {
                if existing.id == case.id {
                    return Err(TestError::Duplicate);
                }
            }
            index += 1;
        }
        let mut slot = 0;
        while slot < C {
            if self.cases[slot].is_none() {
                self.cases[slot] = Some(case);
                self.case_len += 1;
                return Ok(());
            }
            slot += 1;
        }
        Err(TestError::CapacityExceeded)
    }

    /// Finds a test case by identifier.
    pub fn find_case(&self, id: &str) -> Option<TestCase<'a>> {
        let mut index = 0;
        while index < C {
            if let Some(case) = self.cases[index] {
                if case.id == id {
                    return Some(case);
                }
            }
            index += 1;
        }
        None
    }

    /// Records evidence.
    pub fn add_evidence(
        &mut self,
        rights: TestRights,
        evidence: EvidenceRecord<'a>,
    ) -> TestResultValue<()> {
        evidence.validate()?;
        rights.require(TestRights::RECORD_EVIDENCE)?;
        if evidence.audit_evidence && !rights.contains(TestRights::AUDIT_APPEND) {
            return Err(TestError::AuditRequired);
        }
        if self.find_case(evidence.case_id).is_none() {
            return Err(TestError::NotFound);
        }
        if self.evidence_len >= E {
            return Err(TestError::CapacityExceeded);
        }
        let mut slot = 0;
        while slot < E {
            if self.evidence[slot].is_none() {
                self.evidence[slot] = Some(evidence);
                self.evidence_len += 1;
                return Ok(());
            }
            slot += 1;
        }
        Err(TestError::CapacityExceeded)
    }

    /// Counts evidence records for a case.
    pub fn evidence_counts_for_case(&self, case_id: &str) -> (u32, u32) {
        let mut index = 0;
        let mut total = 0u32;
        let mut audit = 0u32;
        while index < E {
            if let Some(record) = self.evidence[index] {
                if record.case_id == case_id {
                    total += 1;
                    if record.audit_evidence {
                        audit += 1;
                    }
                }
            }
            index += 1;
        }
        (total, audit)
    }

    /// Validates a result against its case and evidence requirements.
    pub fn validate_result(&self, result: TestResult<'a>) -> TestResultValue<()> {
        result.validate()?;
        let Some(case) = self.find_case(result.case_id) else {
            return Err(TestError::NotFound);
        };
        if result.status != case.expected_status {
            return Err(TestError::TestFailed);
        }
        if case.requires_evidence && result.evidence_count == 0 {
            return Err(TestError::EvidenceRequired);
        }
        if case.audit_required() && result.audit_evidence_count == 0 {
            return Err(TestError::AuditRequired);
        }
        Ok(())
    }

    /// Evaluates a summary against the plan gate.
    pub fn evaluate_gate(
        &self,
        rights: TestRights,
        summary: HarnessSummary,
    ) -> TestResultValue<()> {
        rights.require(TestRights::RELEASE_GATE)?;
        if self.gate.policy.require_audit && !rights.contains(TestRights::AUDIT_APPEND) {
            return Err(TestError::AuditRequired);
        }
        self.gate.evaluate(summary)
    }
}

impl<'a, const C: usize, const E: usize> Default for TestPlan<'a, C, E> {
    fn default() -> Self {
        Self::new(
            HarnessDescriptor::new("default-harness", 1),
            TestGate::new("host-smoke", GatePolicy::HOST_SMOKE),
        )
    }
}
