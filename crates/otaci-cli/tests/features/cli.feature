Feature: OTACI CLI Release, Audit, and Pull Workflow
  As a firmware release engineer or auditor
  I want to generate keys, push signed firmware with mandatory SBOMs, inspect releases, verify compliance, and pull verified firmware
  So that every OTA release is end-to-end authenticated and CRA-ready

  Scenario: Full happy path from keygen to push, inspect, verify, and pull
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    Then the private key file has 0600 permissions on Unix and keyring.json exists
    When I run otaci push to "acme/gateway-x1:v1.4.0" with version "1.4.0" security version 14 and board "raspberrypi4-64"
    Then the last CLI command succeeds
    When I run otaci inspect with json output on "acme/gateway-x1:v1.4.0"
    Then the last CLI command succeeds
    And the inspect JSON contains version "1.4.0", securityVersion 14, keyid "release-key-2026", and an SBOM referrer
    When I run otaci verify on "acme/gateway-x1:v1.4.0" with min security version 13
    Then the last CLI command succeeds
    When I run otaci pull on "acme/gateway-x1:v1.4.0" for board "raspberrypi4-64" with min security version 13
    Then the last CLI command succeeds
    And the pulled firmware file matches the original firmware bytes

  Scenario: Push fails cleanly when mandatory --sbom is omitted
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push without --sbom to "acme/gateway-x1:v1.4.0"
    Then the last CLI command fails

  Scenario: Verify and pull fail with an untrusted keyring and pull leaves no output file
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push to "acme/gateway-x1:v1.4.0" with version "1.4.0" security version 14 and board "raspberrypi4-64"
    And I generate a different untrusted keyring for key "other-key-2026"
    And I run otaci verify on "acme/gateway-x1:v1.4.0" with the untrusted keyring
    Then the last CLI command fails
    When I run otaci pull on "acme/gateway-x1:v1.4.0" for board "raspberrypi4-64" with the untrusted keyring
    Then the last CLI command fails
    And the pulled output file does not exist

  Scenario: Pull fails on securityVersion downgrade and leaves no output file
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push to "acme/gateway-x1:v1.4.0" with version "1.4.0" security version 14 and board "raspberrypi4-64"
    And I run otaci pull on "acme/gateway-x1:v1.4.0" for board "raspberrypi4-64" with min security version 15
    Then the last CLI command fails
    And the pulled output file does not exist

  Scenario: Pull fails on tampered firmware blob and cleans up partial file
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push to "acme/gateway-x1:v1.4.0" with version "1.4.0" security version 14 and board "raspberrypi4-64"
    And the mock registry corrupts the firmware blob
    And I run otaci pull on "acme/gateway-x1:v1.4.0" for board "raspberrypi4-64" with min security version 13
    Then the last CLI command fails
    And the pulled output file does not exist

  Scenario: Push with optional VEX attaches VEX referrer visible in inspect and passes verify
    Given a running mock OCI registry
    And a temporary workspace with a firmware image, CycloneDX SBOM, and OpenVEX document
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push with VEX to "acme/gateway-x1:v1.4.1" with version "1.4.1" security version 15 and board "raspberrypi4-64"
    Then the last CLI command succeeds
    When I run otaci inspect with json output on "acme/gateway-x1:v1.4.1"
    Then the last CLI command succeeds
    And the inspect JSON includes a VEX referrer
    When I run otaci verify on "acme/gateway-x1:v1.4.1" with min security version 14
    Then the last CLI command succeeds

  Scenario: Broken DSSE and SBOM referrers before valid ones do not block verify or pull
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push to "acme/gateway-x1:v1.4.0" with version "1.4.0" security version 14 and board "raspberrypi4-64"
    And the mock registry prepends broken DSSE and SBOM referrers
    And I run otaci verify on "acme/gateway-x1:v1.4.0" with min security version 13
    Then the last CLI command succeeds
    When I run otaci pull on "acme/gateway-x1:v1.4.0" for board "raspberrypi4-64" with min security version 13
    Then the last CLI command succeeds
    And the pulled firmware file matches the original firmware bytes

  Scenario: Push with streamVerification flags stores metadata and inspect reports it
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push with stream verification type "rugix-bundle-hash" and digest "sha512-256:deadbeef" to "acme/gateway-x1:v1.5.0"
    Then the last CLI command succeeds
    When I run otaci inspect with json output on "acme/gateway-x1:v1.5.0"
    Then the last CLI command succeeds
    And the inspect JSON contains streamVerification type "rugix-bundle-hash" and digest "sha512-256:deadbeef"
    When I run otaci inspect on "acme/gateway-x1:v1.5.0"
    Then the last CLI command succeeds
    And the inspect text output contains "streamVerification: type=rugix-bundle-hash digest=sha512-256:deadbeef"

  Scenario: Push fails when only one streamVerification flag is provided
    Given a running mock OCI registry
    And a temporary workspace with a firmware image and CycloneDX SBOM
    When I run otaci keygen for key "release-key-2026"
    And I run otaci push with only stream verification type "rugix-bundle-hash" to "acme/gateway-x1:v1.5.0"
    Then the last CLI command fails
