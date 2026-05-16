//! Deterministic fixture descriptors and fixed-capacity fixture sets.

use crate::{
    validate_redaction, validate_test_label, DataClass, RedactionState, TestError, TestResultValue,
    TestRights, TraceContext,
};

/// Fixture schema emitted by this crate version.
pub const FIXTURE_SCHEMA_VERSION: &str = "alani.tests.fixture.v1";
/// Fixed digest length for fixture metadata.
pub const FIXTURE_DIGEST_LEN: usize = 32;
/// Maximum fixture records represented by default sets.
pub const MAX_FIXTURES: usize = 256;
/// Maximum fixture label length.
pub const MAX_FIXTURE_LABEL_LEN: usize = 128;

/// Module boundary descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureDescriptor<'a> {
    /// Human-readable descriptor name.
    pub name: &'a str,
    /// Descriptor version.
    pub version: u32,
}

impl<'a> FixtureDescriptor<'a> {
    /// Creates a fixture descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }

    /// Validates descriptor metadata.
    pub fn validate(&self) -> TestResultValue<()> {
        validate_test_label(self.name, MAX_FIXTURE_LABEL_LEN)?;
        if self.version == 0 {
            return Err(TestError::InvalidFixture);
        }
        Ok(())
    }
}

/// Fixture content kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureKind {
    /// ABI catalog or syscall fixture.
    AbiCatalog = 0,
    /// Protocol envelope fixture.
    ProtocolEnvelope = 1,
    /// IPC message, port, or channel fixture.
    IpcMessage = 2,
    /// Filesystem tree, path, inode, or mount fixture.
    FilesystemTree = 3,
    /// Simulator world or QEMU smoke fixture.
    SimWorld = 4,
    /// Corpus record or split manifest fixture.
    CorpusRecord = 5,
    /// Policy document or evaluation fixture.
    PolicyDocument = 6,
    /// Fuzz or property-test seed.
    FuzzSeed = 7,
}

impl FixtureKind {
    /// Stable kind label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::AbiCatalog => "abi_catalog",
            Self::ProtocolEnvelope => "protocol_envelope",
            Self::IpcMessage => "ipc_message",
            Self::FilesystemTree => "filesystem_tree",
            Self::SimWorld => "sim_world",
            Self::CorpusRecord => "corpus_record",
            Self::PolicyDocument => "policy_document",
            Self::FuzzSeed => "fuzz_seed",
        }
    }
}

/// Fixture usage scope.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureScope {
    /// Unit-test fixture.
    Unit = 0,
    /// Integration-test fixture.
    Integration = 1,
    /// Simulation or QEMU fixture.
    Simulation = 2,
    /// Corpus validation fixture.
    Corpus = 3,
    /// Regression fixture.
    Regression = 4,
    /// Release-gate fixture.
    ReleaseGate = 5,
}

impl FixtureScope {
    /// Stable scope label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Integration => "integration",
            Self::Simulation => "simulation",
            Self::Corpus => "corpus",
            Self::Regression => "regression",
            Self::ReleaseGate => "release_gate",
        }
    }
}

/// Fixture lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureState {
    /// Fixture is being assembled.
    Draft = 0,
    /// Fixture is ready for use.
    Ready = 1,
    /// Fixture is known-bad and must not be used for gates.
    Quarantined = 2,
    /// Fixture is retired.
    Retired = 3,
}

impl FixtureState {
    /// Returns `true` when a fixture may be used by a harness.
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// Stable digest for a fixture artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixtureDigest<'a> {
    /// Digest algorithm label.
    pub algorithm: &'a str,
    /// Digest bytes.
    pub bytes: [u8; FIXTURE_DIGEST_LEN],
}

impl<'a> FixtureDigest<'a> {
    /// Creates digest metadata.
    pub const fn new(algorithm: &'a str, bytes: [u8; FIXTURE_DIGEST_LEN]) -> Self {
        Self { algorithm, bytes }
    }

    /// Validates digest metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.algorithm, MAX_FIXTURE_LABEL_LEN)?;
        if self.bytes.iter().all(|byte| *byte == 0) {
            return Err(TestError::InvalidDigest);
        }
        Ok(())
    }
}

/// One fixture record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixtureRecord<'a> {
    /// Fixture identifier.
    pub id: &'a str,
    /// Source path, URI, or generated artifact label.
    pub source: &'a str,
    /// Fixture kind.
    pub kind: FixtureKind,
    /// Fixture scope.
    pub scope: FixtureScope,
    /// Lifecycle state.
    pub state: FixtureState,
    /// Schema version.
    pub schema: &'static str,
    /// Fixture byte length.
    pub byte_len: u64,
    /// Digest metadata.
    pub digest: FixtureDigest<'a>,
    /// Data classification.
    pub data_class: DataClass,
    /// Redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> FixtureRecord<'a> {
    /// Creates a ready fixture record.
    pub const fn new(
        id: &'a str,
        source: &'a str,
        kind: FixtureKind,
        scope: FixtureScope,
        byte_len: u64,
        digest: FixtureDigest<'a>,
    ) -> Self {
        Self {
            id,
            source,
            kind,
            scope,
            state: FixtureState::Ready,
            schema: FIXTURE_SCHEMA_VERSION,
            byte_len,
            digest,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets lifecycle state.
    pub const fn with_state(mut self, state: FixtureState) -> Self {
        self.state = state;
        self
    }

    /// Sets data classification and redaction.
    pub const fn with_data_handling(
        mut self,
        data_class: DataClass,
        redaction: RedactionState,
    ) -> Self {
        self.data_class = data_class;
        self.redaction = redaction;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Returns `true` when fixture changes require audit evidence.
    pub const fn audit_required(self) -> bool {
        self.data_class.requires_redaction()
            || self.trace.has_flags(crate::TRACE_FLAG_AUDIT_REQUIRED)
    }

    /// Validates fixture metadata.
    pub fn validate(self) -> TestResultValue<()> {
        validate_test_label(self.id, MAX_FIXTURE_LABEL_LEN)?;
        validate_test_label(self.source, MAX_FIXTURE_LABEL_LEN)?;
        if self.schema != FIXTURE_SCHEMA_VERSION || self.byte_len == 0 {
            return Err(TestError::InvalidFixture);
        }
        if matches!(self.state, FixtureState::Ready) {
            self.digest.validate()?;
        }
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }
}

/// Fixed-capacity fixture set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureSet<'a, const N: usize> {
    /// Fixture descriptor.
    pub descriptor: FixtureDescriptor<'a>,
    records: [Option<FixtureRecord<'a>>; N],
    len: usize,
}

impl<'a, const N: usize> FixtureSet<'a, N> {
    /// Creates an empty fixture set.
    pub fn new(descriptor: FixtureDescriptor<'a>) -> Self {
        Self {
            descriptor,
            records: [None; N],
            len: 0,
        }
    }

    /// Returns number of records.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no records are present.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns set capacity.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns a record by slot.
    pub const fn record_at(&self, index: usize) -> Option<FixtureRecord<'a>> {
        if index >= N {
            return None;
        }
        self.records[index]
    }

    /// Finds a fixture by identifier.
    pub fn find(&self, id: &str) -> Option<FixtureRecord<'a>> {
        let mut index = 0;
        while index < N {
            if let Some(record) = self.records[index] {
                if record.id == id {
                    return Some(record);
                }
            }
            index += 1;
        }
        None
    }

    /// Adds a fixture record.
    pub fn add(&mut self, rights: TestRights, record: FixtureRecord<'a>) -> TestResultValue<()> {
        self.descriptor.validate()?;
        record.validate()?;
        rights.require(TestRights::MANAGE_FIXTURES.union(TestRights::RECORD_EVIDENCE))?;
        if record.audit_required() && !rights.contains(TestRights::AUDIT_APPEND) {
            return Err(TestError::AuditRequired);
        }
        if self.len >= N {
            return Err(TestError::CapacityExceeded);
        }
        let mut index = 0;
        while index < N {
            if let Some(existing) = self.records[index] {
                if existing.id == record.id {
                    return Err(TestError::Duplicate);
                }
            }
            index += 1;
        }
        let mut slot = 0;
        while slot < N {
            if self.records[slot].is_none() {
                self.records[slot] = Some(record);
                self.len += 1;
                return Ok(());
            }
            slot += 1;
        }
        Err(TestError::CapacityExceeded)
    }

    /// Marks a fixture retired.
    pub fn retire(&mut self, rights: TestRights, id: &str) -> TestResultValue<FixtureRecord<'a>> {
        rights.require(TestRights::MANAGE_FIXTURES.union(TestRights::RECORD_EVIDENCE))?;
        let mut index = 0;
        while index < N {
            if let Some(mut record) = self.records[index] {
                if record.id == id {
                    record.state = FixtureState::Retired;
                    self.records[index] = Some(record);
                    return Ok(record);
                }
            }
            index += 1;
        }
        Err(TestError::NotFound)
    }

    /// Counts usable fixture records.
    pub const fn ready_count(&self) -> usize {
        let mut index = 0;
        let mut count = 0;
        while index < N {
            if let Some(record) = self.records[index] {
                if record.state.is_usable() {
                    count += 1;
                }
            }
            index += 1;
        }
        count
    }
}

impl<'a, const N: usize> Default for FixtureSet<'a, N> {
    fn default() -> Self {
        Self::new(FixtureDescriptor::new("default-fixtures", 1))
    }
}
