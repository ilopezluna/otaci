Feature: OTACI Embedded Linux Reference OTA Agent
  As an embedded Linux device running otaci-agent
  I want to poll an OCI channel, verify signatures and anti-downgrade before download, install into the inactive A/B slot, and confirm or roll back after reboot
  So that devices stay securely up to date without bricking

  Scenario: Full A/B lifecycle installs update, confirms after reboot, and skips unchanged polls
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring
    When I run otaci-agent --once
    Then the agent exits successfully
    And state.json has a pending update for security version 14
    And mock updater slot-b contains the firmware bundle and active slot is still "slot-a"
    When I run otaci-agent --once with healthcheck "true"
    Then the agent exits successfully
    And state.json has current security version 14 and no pending update
    And mock updater active slot is "slot-b" and last action is "mark_good"
    When I reset the registry blob download counter
    And I run otaci-agent --once
    Then the agent exits successfully
    And zero firmware blobs were downloaded from the registry

  Scenario: Failing healthcheck triggers mark_bad rollback and preserves previous security version
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring at initial security version 13
    When I run otaci-agent --once
    Then the agent exits successfully
    And state.json has a pending update for security version 14
    When I run otaci-agent --once with healthcheck "false"
    Then the agent exits with an error
    And state.json has current security version 13 and no pending update
    And mock updater active slot is "slot-a" and last action is "mark_bad"

  Scenario: Downgrade release is rejected without invoking updater install
    Given a mock OCI registry with a signed release v1.3.0 at security version 13 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring at initial security version 14
    When I run otaci-agent --once
    Then the agent exits with an error
    And mock updater has 0 installs
    And state.json has current security version 14 and no pending update

  Scenario: Tampered firmware blob is rejected without invoking updater install
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring at initial security version 13
    And the registry corrupts the firmware blob
    When I run otaci-agent --once
    Then the agent exits with an error
    And mock updater has 0 installs
    And state.json has current security version 13 and no pending update

  Scenario: Automatic bootloader rollback is not mis-confirmed
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring at initial security version 13
    When I run otaci-agent --once
    Then the agent exits successfully
    And state.json has a pending update for security version 14
    When the bootloader automatically rolls back to "slot-a"
    And I run otaci-agent --once with healthcheck "true"
    Then the agent exits with an error
    And state.json has current security version 13 and no pending update
    And state.json current digest is null
    And mock updater did not call mark_good and active slot is "slot-a"

  Scenario: Poll before reboot is a no-op and preserves pending update
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring at initial security version 13
    When I run otaci-agent --once
    Then the agent exits successfully
    And state.json has a pending update for security version 14
    When the device has not rebooted yet
    And I run otaci-agent --once with healthcheck "true"
    Then the agent exits successfully
    And state.json has a pending update for security version 14
    And mock updater has 1 installs
    And mock updater did not call mark_good and active slot is "slot-a"

  Scenario: Subsequent poll after rollback skips re-installing the failed digest
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring at initial security version 13
    When I run otaci-agent --once
    Then the agent exits successfully
    When the bootloader automatically rolls back to "slot-a"
    And I run otaci-agent --once with healthcheck "true"
    Then the agent exits with an error
    When I reset the registry blob download counter
    And I run otaci-agent --once
    Then the agent exits successfully
    And mock updater has 1 installs
    And zero firmware blobs were downloaded from the registry
    And state.json has current security version 13 and no pending update

  Scenario: Legacy state.json missing target_slot and install_boot_id does not mis-confirm
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with a legacy state.json pending update for security version 14 at current security version 13
    When I run otaci-agent --once with healthcheck "true"
    Then the agent exits with an error
    And state.json has current security version 13 and no pending update
    And state.json current digest is null
    And mock updater did not call mark_good and active slot is "slot-a"

  Scenario: Broken DSSE referrer before valid signature does not block update
    Given a mock OCI registry with a signed release v1.4.0 at security version 14 on "acme/gateway-x1:stable"
    And an agent workspace with trusted keyring at initial security version 13
    And the registry prepends a broken DSSE referrer
    When I run otaci-agent --once
    Then the agent exits successfully
    And state.json has a pending update for security version 14

  Scenario: Streaming install verifies DSSE before handoff and fetches only a byte range via local proxy
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and matching digest
    And an agent workspace with trusted keyring at initial security version 14
    And mock updater streaming mode is enabled
    When I run otaci-agent --once
    Then the agent exits successfully
    And state.json has a pending update for security version 15
    And zero full firmware blobs were downloaded from the registry
    And at least 1 Range request was served for the firmware blob
    And mock updater slot-b contains the first 16 bytes of the firmware bundle and last action is "install_stream"

  Scenario: Streaming release falls back to staged install when updater does not support streaming
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and matching digest
    And an agent workspace with trusted keyring at initial security version 14
    When I run otaci-agent --once
    Then the agent exits successfully
    And state.json has a pending update for security version 15
    And exactly 1 full firmware blob was downloaded from the registry
    And mock updater slot-b contains the firmware bundle and active slot is still "slot-a"
    And mock updater active slot is "slot-a" and last action is "install"

  Scenario: Failed streaming install leaves no pending update or current digest change
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and digest "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    And an agent workspace with trusted keyring at initial security version 14
    And mock updater streaming mode is enabled
    When I run otaci-agent --once
    Then the agent exits with an error
    And mock updater has 0 installs
    And state.json has current security version 14 and no pending update
    And state.json current digest is null

  Scenario: Streaming release with downgrade is rejected before starting proxy or fetching firmware blob
    Given a mock OCI registry with a signed streaming release v1.3.0 at security version 13 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and digest "sha512-256:deadbeef"
    And an agent workspace with trusted keyring at initial security version 14
    And mock updater streaming mode is enabled
    When I run otaci-agent --once
    Then the agent exits with an error
    And mock updater has 0 installs
    And zero firmware blob requests of any kind hit the registry

  Scenario: Streaming release with untrusted key is rejected before starting proxy or fetching firmware blob
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and digest "sha512-256:deadbeef"
    And an agent workspace with an untrusted keyring at initial security version 14
    And mock updater streaming mode is enabled
    When I run otaci-agent --once
    Then the agent exits with an error
    And mock updater has 0 installs
    And zero firmware blob requests of any kind hit the registry

  Scenario: Rugix updater streams via local Range proxy and commits after reboot
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and matching digest
    And an agent workspace with trusted keyring at initial security version 14
    And a fake rugix-ctrl binary on PATH with active group "a"
    When I run otaci-agent --once with rugix updater
    Then the agent exits successfully
    And state.json has a pending update for security version 15
    And zero full firmware blobs were downloaded from the registry
    And at least 1 Range request was served for the firmware blob
    And fake rugix-ctrl received --reboot set, --boot-group "b", and matching --bundle-hash and fetched the first 16 bytes
    When the Rugix device reboots
    And I run otaci-agent --once with rugix updater and healthcheck "true"
    Then the agent exits successfully
    And state.json has current security version 15 and no pending update
    And fake rugix-ctrl committed the update

  Scenario: Rugix updater rollback does not call system commit
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and matching digest
    And an agent workspace with trusted keyring at initial security version 14
    And a fake rugix-ctrl binary on PATH with active group "a"
    When I run otaci-agent --once with rugix updater
    Then the agent exits successfully
    When the device reboots into rugix group "a"
    And I run otaci-agent --once with rugix updater and healthcheck "true"
    Then the agent exits with an error
    And state.json has current security version 14 and no pending update
    And fake rugix-ctrl did not commit the update

  Scenario: Rugix updater rejects mismatched bundle-hash during streaming install
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and digest "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    And an agent workspace with trusted keyring at initial security version 14
    And a fake rugix-ctrl binary on PATH with active group "a"
    When I run otaci-agent --once with rugix updater
    Then the agent exits with an error
    And state.json has current security version 14 and no pending update

  Scenario: Rugix updater reboots back to default group on failed healthcheck so a newer release can install
    Given a mock OCI registry with a signed streaming release v1.5.0 at security version 15 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and matching digest
    And an agent workspace with trusted keyring at initial security version 14
    And a fake rugix-ctrl binary on PATH with active group "a"
    When I run otaci-agent --once with rugix updater
    Then the agent exits successfully
    When the Rugix device reboots
    And I run otaci-agent --once with rugix updater and healthcheck "false"
    Then the agent exits with an error
    And state.json has current security version 14 and no pending update
    And fake rugix-ctrl rebooted back to default group without committing
    When the registry publishes a newer signed streaming release v1.6.0 at security version 16 on "acme/gateway-x1:stable" with streamVerification type "rugix-bundle-hash" and matching digest
    And I run otaci-agent --once with rugix updater
    Then the agent exits successfully
    And state.json has a pending update for security version 16
    When the Rugix device reboots
    And I run otaci-agent --once with rugix updater and healthcheck "true"
    Then the agent exits successfully
    And state.json has current security version 16 and no pending update
    And fake rugix-ctrl committed the update
