Feature: Hardware Target Resolution
  As an OTACI client
  I want to resolve the right firmware manifest for my hardware target from an OCI Image Index
  And also support single-manifest repositories directly

  Scenario: Resolve board and revision from a multi-board Image Index
    Given a multi-board OCI Image Index with rpi4 rev 1.2, rpi4 rev 1.4, and x86_64 mock
    When I resolve target os "linux" arch "arm64" board "raspberrypi4-64" revision "1.2"
    Then resolution returns descriptor digest "sha256:1111111111111111111111111111111111111111111111111111111111111111"

  Scenario: Resolve board without specifying revision
    Given a multi-board OCI Image Index with rpi4 rev 1.2, rpi4 rev 1.4, and x86_64 mock
    When I resolve target os "linux" arch "amd64" board "x86_64-mock" without revision
    Then resolution returns descriptor digest "sha256:3333333333333333333333333333333333333333333333333333333333333333"

  Scenario: Unknown board or revision fails resolution
    Given a multi-board OCI Image Index with rpi4 rev 1.2, rpi4 rev 1.4, and x86_64 mock
    When I resolve target os "linux" arch "arm64" board "raspberrypi4-64" revision "9.9"
    Then resolution fails with no matching target

  Scenario: Single-manifest passthrough supports multiple layers
    Given a single Firmware Manifest JSON with 2 layers
    When I resolve target os "linux" arch "arm64" board "raspberrypi4-64" without revision
    Then resolution passes through the inline manifest with 2 layers
