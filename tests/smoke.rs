use alani_tests::*;

fn digest(byte: u8) -> [u8; 32] {
    [byte; 32]
}

#[test]
fn repository_identity_and_catalog_are_stable() {
    assert_eq!(repository_name(), "alani-tests");
    assert_eq!(aliases(), &["alani-conformance"]);
    assert_eq!(
        module_names(),
        &["conformance", "fixtures", "harness", "regression"]
    );
    assert_eq!(component_info().status, ComponentStatus::Experimental);
    assert!(test_catalog().validate().is_ok());
    assert_eq!(TestRights::from_bits(1 << 63), Err(TestError::ReservedBits));
}

#[test]
fn conformance_matrix_enforces_trace_audit_and_negative_coverage() {
    let version = ContractVersion::new("alani-abi", 1, 0, 0);
    let trace = TraceContext::root(1, 2).with_flags(TRACE_FLAG_AUDIT_REQUIRED);
    let case = ConformanceCase::new(
        "D42-AC-04",
        "alani-tests",
        "alani-abi",
        ConformanceDomain::Abi,
        version,
    )
    .with_trace(trace);

    let mut matrix: ConformanceMatrix<4> =
        ConformanceMatrix::new(ConformanceDescriptor::new("mvk-matrix", 1));
    assert_eq!(
        matrix.add_case(TestRights::MANAGE_CONFORMANCE, case),
        Err(TestError::AuditRequired)
    );
    matrix
        .add_case(
            TestRights::MANAGE_CONFORMANCE.union(TestRights::AUDIT_APPEND),
            case,
        )
        .unwrap();

    let weak = ConformanceOutcome::new(
        "D42-AC-04",
        CompatibilityLevel::Experimental,
        ExpectedStatus::Pass,
    )
    .with_evidence(false, true, true, true);
    assert_eq!(matrix.evaluate(weak), Err(TestError::CompatibilityFailure));

    let strong = ConformanceOutcome::new(
        "D42-AC-04",
        CompatibilityLevel::Compatible,
        ExpectedStatus::Pass,
    )
    .with_evidence(true, true, true, true);
    assert!(matrix.evaluate(strong).is_ok());
}

#[test]
fn fixture_set_validates_digests_evidence_and_sensitive_audit() {
    let zero_digest = FixtureDigest::new("sha256", [0; FIXTURE_DIGEST_LEN]);
    let bad = FixtureRecord::new(
        "fixture:zero",
        "corpus/data/test.jsonl",
        FixtureKind::CorpusRecord,
        FixtureScope::Corpus,
        128,
        zero_digest,
    );
    assert_eq!(bad.validate(), Err(TestError::InvalidDigest));

    let record = FixtureRecord::new(
        "fixture:corpus:test",
        "corpus/data/test.jsonl",
        FixtureKind::CorpusRecord,
        FixtureScope::Corpus,
        128,
        FixtureDigest::new("sha256", digest(3)),
    )
    .with_data_handling(DataClass::Sensitive, RedactionState::SensitiveRedacted);

    let mut set: FixtureSet<2> = FixtureSet::new(FixtureDescriptor::new("fixtures", 1));
    let base_rights = TestRights::MANAGE_FIXTURES.union(TestRights::RECORD_EVIDENCE);
    assert_eq!(set.add(base_rights, record), Err(TestError::AuditRequired));
    set.add(base_rights.union(TestRights::AUDIT_APPEND), record)
        .unwrap();
    assert_eq!(set.ready_count(), 1);
    assert_eq!(
        set.retire(base_rights, "fixture:corpus:test")
            .unwrap()
            .state,
        FixtureState::Retired
    );
}

#[test]
fn harness_plan_requires_evidence_and_release_gate_authority() {
    let gate = TestGate::new("mvk-release", GatePolicy::STRICT).with_min_cases(1);
    let mut plan: TestPlan<2, 2> = TestPlan::new(HarnessDescriptor::new("host-harness", 1), gate);
    let case = TestCase::new("case:release", "ALANI-D45-REQ-01", TestKind::ReleaseGate)
        .with_severity(TestSeverity::Critical)
        .with_trace(TraceContext::root(5, 6).with_flags(TRACE_FLAG_AUDIT_REQUIRED));

    assert_eq!(
        plan.add_case(TestRights::RUN, case),
        Err(TestError::AuditRequired)
    );
    plan.add_case(TestRights::RUN.union(TestRights::AUDIT_APPEND), case)
        .unwrap();

    let evidence = EvidenceRecord::new(
        "evidence:release",
        "case:release",
        "target/report.json",
        512,
        digest(9),
    )
    .audit_evidence(true);
    assert_eq!(
        plan.add_evidence(TestRights::RECORD_EVIDENCE, evidence),
        Err(TestError::AuditRequired)
    );
    plan.add_evidence(
        TestRights::RECORD_EVIDENCE.union(TestRights::AUDIT_APPEND),
        evidence,
    )
    .unwrap();

    let result = TestResult::passed("case:release", 4, 1_000).with_evidence(1, 1);
    assert!(plan.validate_result(result).is_ok());
    let summary = HarnessSummary::default().record(result);

    assert_eq!(
        plan.evaluate_gate(TestRights::READ, summary),
        Err(TestError::AccessDenied)
    );
    assert_eq!(
        plan.evaluate_gate(TestRights::RELEASE_GATE, summary),
        Err(TestError::AuditRequired)
    );
    assert!(plan
        .evaluate_gate(
            TestRights::RELEASE_GATE.union(TestRights::AUDIT_APPEND),
            summary
        )
        .is_ok());

    let failed = HarnessSummary {
        total: 1,
        failed: 1,
        evidence_count: 1,
        audit_evidence_count: 1,
        ..HarnessSummary::default()
    };
    assert_eq!(
        plan.evaluate_gate(
            TestRights::RELEASE_GATE.union(TestRights::AUDIT_APPEND),
            failed
        ),
        Err(TestError::GateFailed)
    );
}

#[test]
fn regression_suite_blocks_release_until_high_severity_cases_are_fixed() {
    let case = RegressionCase::new(
        "regression:security:001",
        "issue:001",
        "ALANI-D45-REQ-03",
        "case:release",
        RegressionTrigger::Security,
        RegressionSeverity::High,
        1,
    );
    let mut suite: RegressionSuite<2> =
        RegressionSuite::new(RegressionDescriptor::new("regressions", 1));

    assert_eq!(
        suite.add(TestRights::MANAGE_REGRESSIONS, case),
        Err(TestError::AuditRequired)
    );
    suite
        .add(
            TestRights::MANAGE_REGRESSIONS.union(TestRights::AUDIT_APPEND),
            case,
        )
        .unwrap();
    assert_eq!(suite.open_blockers(), 1);
    assert_eq!(suite.assert_release_ready(), Err(TestError::RegressionOpen));

    let fixed = suite
        .update_state(
            TestRights::MANAGE_REGRESSIONS.union(TestRights::AUDIT_APPEND),
            "regression:security:001",
            RegressionState::Fixed,
            2,
        )
        .unwrap();
    assert_eq!(fixed.state, RegressionState::Fixed);
    assert_eq!(suite.open_blockers(), 0);
    assert!(suite.assert_release_ready().is_ok());
}

#[test]
fn redaction_trace_and_label_validation_fail_closed() {
    assert_eq!(
        validate_redaction(DataClass::Secret, RedactionState::Operational),
        Err(TestError::InvalidRedaction)
    );
    assert_eq!(
        TraceContext::EMPTY.with_flags(1 << 31).validate(),
        Err(TestError::ReservedBits)
    );
    assert_eq!(
        validate_test_label("bad label", MAX_TEST_LABEL_LEN),
        Err(TestError::InvalidLabel)
    );
}
