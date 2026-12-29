Feature: OTACI OCI 1.1 HTTP Client
  As an OTACI CLI or device agent
  I want to push, discover, and stream-verify OCI 1.1 firmware artifacts and referrers
  So that I can distribute CRA-compliant firmware through any OCI 1.1 or legacy registry

  Scenario: Parse and normalize OCI image references
    When I parse image reference "docker.io/acme/gateway-x1:v1.4.0"
    Then the parsed registry is "registry-1.docker.io" and repository is "acme/gateway-x1" and tag is "v1.4.0" and scheme is "https"
    When I parse image reference "http://127.0.0.1:5000/acme/gateway-x1:stable"
    Then the parsed registry is "127.0.0.1:5000" and repository is "acme/gateway-x1" and tag is "stable" and scheme is "http"

  Scenario: End-to-end push and pull of firmware, config, blob, SBOM, and DSSE signature
    Given a mock OCI registry with native referrers enabled
    When I push a complete OTACI release to "acme/gateway-x1:v1.4.0"
    And I push the same firmware blob again
    Then the duplicate blob upload is skipped
    When I pull and verify the OTACI release from "acme/gateway-x1:v1.4.0"
    Then the pulled release passes OTACI verification and streaming blob SHA-256 matches

  Scenario: Anonymous 401 Bearer token challenge and retry
    Given a mock OCI registry requiring anonymous Bearer token auth
    When I push a complete OTACI release to "acme/gateway-x1:v1.4.0"
    And I pull and verify the OTACI release from "acme/gateway-x1:v1.4.0"
    Then the pulled release passes OTACI verification and streaming blob SHA-256 matches

  Scenario: Basic-authenticated 401 Bearer token challenge and retry
    Given a mock OCI registry requiring Basic-authenticated Bearer token auth for user "ci-bot" and password "secret-token"
    And an OCI client authenticated as "ci-bot" with password "secret-token"
    When I push a complete OTACI release to "acme/gateway-x1:v1.4.0"
    And I pull and verify the OTACI release from "acme/gateway-x1:v1.4.0"
    Then the pulled release passes OTACI verification and streaming blob SHA-256 matches

  Scenario: Legacy registry 404 referrers fallback to sha256-<hex> tag schema
    Given a legacy mock OCI registry without native referrers support
    When I push a complete OTACI release to "acme/gateway-x1:v1.4.0"
    Then the fallback referrers tag exists on the registry
    When I query DSSE referrers for the pushed firmware manifest
    Then exactly 1 DSSE referrer descriptor is returned
    When I query CycloneDX SBOM referrers for the pushed firmware manifest
    Then exactly 1 SBOM referrer descriptor is returned

  Scenario: Streaming blob download fails when registry serves corrupted bytes
    Given a mock OCI registry with native referrers enabled
    When I push a complete OTACI release to "acme/gateway-x1:v1.4.0"
    And the registry corrupts the stored firmware blob bytes
    And I stream-pull the firmware blob by its original digest
    Then the streaming blob pull fails with a digest mismatch

  Scenario: HEAD digest check detects unchanged and updated channel tags
    Given a mock OCI registry with native referrers enabled
    When I push a complete OTACI release to "acme/gateway-x1:stable"
    And I check the HEAD digest of "acme/gateway-x1:stable"
    Then the HEAD digest matches the pushed firmware manifest digest
    When I push an updated OTACI release to "acme/gateway-x1:stable"
    And I check the HEAD digest of "acme/gateway-x1:stable"
    Then the HEAD digest changed to the new firmware manifest digest

  Scenario: Authenticated blob HEAD and Range GET return partial content slice
    Given a mock OCI registry requiring Basic-authenticated Bearer token auth for user "ci-bot" and password "secret-token"
    And an OCI client authenticated as "ci-bot" with password "secret-token"
    When I push a complete OTACI release to "acme/gateway-x1:v1.4.0"
    And I HEAD the firmware blob
    Then the blob HEAD response has status 200 and full Content-Length and Accept-Ranges "bytes"
    When I GET the firmware blob with Range "bytes=0-15"
    Then the blob Range response has status 206 and exact bytes 0..16 and matching Content-Range
    When I GET the firmware blob with Range "bytes=9999-10010"
    Then the blob Range response has status 416 and unsatisfiable Content-Range
