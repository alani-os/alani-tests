//! Regression case metadata and release-blocking regression suites.

use crate::{
    validate_redaction, validate_test_label, DataClass, RedactionState, TestError, TestResultValue,
    TestRights, TraceContext,
};

/// Maximum regression cases represented by default suites.
pub const MAX_REGRESSION_CASES: usize = 256;
/// Maximum regression label length.
pub const MAX_REGRESSION_LABEL_LEN: usize = 128;

/// Module boundary descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegressionDescriptor<'a> {
    /// Human-readable descriptor name.
    pub name: &'a str,
    /// Descriptor version.
    pub version: u32,
}

impl<'a> RegressionDescriptor<'a> {
    /// Creates a regression descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }

    /// Validates descriptor metadata.
    pub fn validate(&self) -> TestResultValue<()> {
        validate_test_label(self.name, MAX_REGRESSION_LABEL_LEN)?;
        if self.version == 0 {
            return Err(TestError::InvalidRegression);
        }
        Ok(())
    }
}

/// Regression trigger source.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegressionTrigger {
    /// ABI or protocol compatibility trigger.
    Compatibility = 0,
    /// Security or authorization trigger.
    Security = 1,
    /// Filesystem/storage/persistence trigger.
    Persistence = 2,
    /// Simulation or QEMU trigger.
    Simulation = 3,
    /// Corpus validation trigger.
    Corpus = 4,
    /// Fuzz or property-test trigger.
    Fuzz = 5,
    /// Performance threshold trigger.
    Performance = 6,
    /// Release gate trigger.
    Release = 7,
}

impl RegressionTrigger {
    /// Stable trigger label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Compatibility => "compatibility",
            Self::Security => "security",
            Self::Persistence => "persistence",
            Self::Simulation => "simulation",
            Self::Corpus => "corpus",
            Self::Fuzz => "fuzz",
            Self::Performance => "performance",
            Self::Release => "release",
        }
    }
}

/// Regression severity.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RegressionSeverity {
    /// Informational regression.
    Info = 0,
    /// Low severity.
    Low = 1,
    /// Medium severity.
    Medium = 2,
    /// High severity.
    High = 3,
    /// Critical severity.
    Critical = 4,
}

impl RegressionSeverity {
    /// Returns `true` when an open regression blocks a release gate.
    pub const fn blocks_release(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

/// Regression lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegressionState {
    /// Regression is open.
    Open = 0,
    /// Fix is claimed but not verified.
    Fixed = 1,
    /// Fix is verified by evidence.
    Verified = 2,
    /// Regression was waived.
    Waived = 3,
    /// Regression was reopened.
    Reopened = 4,
}

impl RegressionState {
    /// Returns `true` when the regression remains open.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Open | Self::Reopened)
    }
}

/// One regression case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegressionCase<'a> {
    /// Regression identifier.
    pub id: &'a str,
    /// External issue, PR, or evidence label.
    pub issue: &'a str,
    /// Requirement covered by the regression.
    pub requirement: &'a str,
    /// Required test case identifier.
    pub required_case: &'a str,
    /// Trigger source.
    pub trigger: RegressionTrigger,
    /// Severity.
    pub severity: RegressionSeverity,
    /// Lifecycle state.
    pub state: RegressionState,
    /// First-seen counter.
    pub first_seen_counter: u64,
    /// Fixed counter; zero means not fixed.
    pub fixed_counter: u64,
    /// Data classification.
    pub data_class: DataClass,
    /// Redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> RegressionCase<'a> {
    /// Creates an open regression case.
    pub const fn new(
        id: &'a str,
        issue: &'a str,
        requirement: &'a str,
        required_case: &'a str,
        trigger: RegressionTrigger,
        severity: RegressionSeverity,
        first_seen_counter: u64,
    ) -> Self {
        Self {
            id,
            issue,
            requirement,
            required_case,
            trigger,
            severity,
            state: RegressionState::Open,
            first_seen_counter,
            fixed_counter: 0,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets state and fixed counter.
    pub const fn with_state(mut self, state: RegressionState, fixed_counter: u64) -> Self {
        self.state = state;
        self.fixed_counter = fixed_counter;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Returns `true` when this regression blocks release.
    pub const fn blocks_release(self) -> bool {
        self.state.is_open() && self.severity.blocks_release()
    }

    /// Returns `true` when changes to this regression require audit evidence.
    pub const fn audit_required(self) -> bool {
        self.severity.blocks_release()
            || matches!(
                self.trigger,
                RegressionTrigger::Security | RegressionTrigger::Release
            )
            || self.trace.has_flags(crate::TRACE_FLAG_AUDIT_REQUIRED)
    }

    /// Validates regression metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.id, MAX_REGRESSION_LABEL_LEN)?;
        validate_test_label(self.issue, MAX_REGRESSION_LABEL_LEN)?;
        validate_test_label(self.requirement, MAX_REGRESSION_LABEL_LEN)?;
        validate_test_label(self.required_case, MAX_REGRESSION_LABEL_LEN)?;
        if self.first_seen_counter == 0 {
            return Err(TestError::InvalidRegression);
        }
        if matches!(
            self.state,
            RegressionState::Fixed | RegressionState::Verified
        ) && self.fixed_counter < self.first_seen_counter
        {
            return Err(TestError::InvalidRegression);
        }
        if matches!(self.state, RegressionState::Verified) && self.fixed_counter == 0 {
            return Err(TestError::EvidenceRequired);
        }
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }
}

/// Fixed-capacity regression suite.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegressionSuite<'a, const N: usize> {
    /// Regression descriptor.
    pub descriptor: RegressionDescriptor<'a>,
    cases: [Option<RegressionCase<'a>>; N],
    len: usize,
}

impl<'a, const N: usize> RegressionSuite<'a, N> {
    /// Creates an empty regression suite.
    pub fn new(descriptor: RegressionDescriptor<'a>) -> Self {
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

    /// Returns suite capacity.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns a case by slot.
    pub const fn case_at(&self, index: usize) -> Option<RegressionCase<'a>> {
        if index >= N {
            return None;
        }
        self.cases[index]
    }

    /// Finds a regression by identifier.
    pub fn find(&self, id: &str) -> Option<RegressionCase<'a>> {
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

    /// Adds a regression case.
    pub fn add(&mut self, rights: TestRights, case: RegressionCase<'a>) -> TestResultValue<()> {
        self.descriptor.validate()?;
        case.validate()?;
        rights.require(TestRights::MANAGE_REGRESSIONS)?;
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

    /// Updates a regression state.
    pub fn update_state(
        &mut self,
        rights: TestRights,
        id: &str,
        state: RegressionState,
        counter: u64,
    ) -> TestResultValue<RegressionCase<'a>> {
        rights.require(TestRights::MANAGE_REGRESSIONS)?;
        let mut index = 0;
        while index < N {
            if let Some(mut case) = self.cases[index] {
                if case.id == id {
                    if case.audit_required() && !rights.contains(TestRights::AUDIT_APPEND) {
                        return Err(TestError::AuditRequired);
                    }
                    if counter < case.first_seen_counter {
                        return Err(TestError::InvalidRegression);
                    }
                    case.state = state;
                    case.fixed_counter = if state.is_open() { 0 } else { counter };
                    case.validate()?;
                    self.cases[index] = Some(case);
                    return Ok(case);
                }
            }
            index += 1;
        }
        Err(TestError::NotFound)
    }

    /// Counts open release-blocking regressions.
    pub const fn open_blockers(&self) -> u32 {
        let mut index = 0;
        let mut count = 0u32;
        while index < N {
            if let Some(case) = self.cases[index] {
                if case.blocks_release() {
                    count += 1;
                }
            }
            index += 1;
        }
        count
    }

    /// Fails closed if open blocker regressions remain.
    pub const fn assert_release_ready(&self) -> TestResultValue<()> {
        if self.open_blockers() != 0 {
            return Err(TestError::RegressionOpen);
        }
        Ok(())
    }
}

impl<'a, const N: usize> Default for RegressionSuite<'a, N> {
    fn default() -> Self {
        Self::new(RegressionDescriptor::new("default-regressions", 1))
    }
}
