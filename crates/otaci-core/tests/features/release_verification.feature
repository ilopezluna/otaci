Feature: OTACI Release Verification
  As a conforming OTACI verifier
  I want to verify DSSE Ed25519 signatures, release statements, anti-downgrade, and SHA-256 digests
  So that devices only install authentic, CRA-compliant, non-downgraded firmware

  Scenario: Valid release passes verification
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification succeeds with matched key "release-key-2026"
    And verifying the firmware blob SHA-256 digest succeeds

  Scenario: Key rotation succeeds with multiple signatures in one DSSE envelope
    Given a trusted signing key "release-key-2026"
    And an untrusted signing key "release-key-2025"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement signed by "release-key-2025" and also signed by "release-key-2026"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 14
    Then verification succeeds with matched key "release-key-2026"

  Scenario: Untrusted or unknown keyid is rejected
    Given a trusted signing key "release-key-2026"
    And an untrusted signing key "rogue-key-9999"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement signed by "rogue-key-9999" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification fails with error "untrusted_key"

  Scenario: Tampered DSSE payload is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    And the DSSE envelope payload is tampered
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification fails with error "invalid_signature"

  Scenario: Mismatched subjectDigest is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement with a mismatched subject digest signed by "release-key-2026"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification fails with error "subject_digest_mismatch"

  Scenario: Empty sbomDigest is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement with an empty sbomDigest signed by "release-key-2026"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification fails with error "missing_sbom_digest"

  Scenario: Missing sbomDigest field in JSON is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement with a missing sbomDigest field signed by "release-key-2026"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification fails with error "missing_sbom_digest"

  Scenario: Expired signature is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2027-03-26T19:00:01Z" with current security version 13
    Then verification fails with error "signature_expired"

  Scenario: Non-expiring signature without expiresAt remains valid
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a non-expiring release statement signed by "release-key-2026"
    When I verify the release at "2040-01-01T00:00:00Z" with current security version 13
    Then verification succeeds with matched key "release-key-2026"

  Scenario: Security version downgrade is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 13 and 1 layer
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 14
    Then verification fails with error "security_version_downgrade"

  Scenario: Tampered firmware payload blob fails SHA-256 verification
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification succeeds with matched key "release-key-2026"
    And verifying a tampered firmware blob fails with digest mismatch

  Scenario: Valid streamVerification in FirmwareConfig passes verification and round-trips JSON
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And the firmware config has streamVerification type "rugix-bundle-hash" and digest "sha512-256:abcd1234"
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification succeeds with matched key "release-key-2026"
    And the serialized firmware config contains streamVerification type "rugix-bundle-hash" and digest "sha512-256:abcd1234"

  Scenario: Empty streamVerification type is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And the firmware config has streamVerification type "" and digest "sha512-256:abcd1234"
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification fails with error "invalid_stream_verification"

  Scenario: Empty streamVerification digest is rejected
    Given a trusted signing key "release-key-2026"
    And a valid firmware manifest with security version 14 and 1 layer
    And the firmware config has streamVerification type "rugix-bundle-hash" and digest ""
    And a release statement signed by "release-key-2026" expiring at "2027-03-26T19:00:00Z"
    When I verify the release at "2026-12-26T20:00:00Z" with current security version 13
    Then verification fails with error "invalid_stream_verification"
