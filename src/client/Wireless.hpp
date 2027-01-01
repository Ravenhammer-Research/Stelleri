#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::client {

  /// One desired station network from the running configuration
  /// (`stelleri-wireless:wireless/network`). Secrets are deliberately
  /// not carried here: show surfaces never need them, and a struct that
  /// cannot hold a passphrase cannot leak one into a table.
  struct WirelessNetwork {
    std::string interface;
    std::string ssid;
    std::string security; // OPEN, WPA2_PERSONAL, WPA3_SAE, ...
    bool enabled{true};
    std::int32_t priority{0};
    bool hidden{false};
    std::string bssid; // pinned BSSID, empty = roam
    std::vector<std::uint32_t> frequencies; // MHz
    std::string eapMethod; // enterprise only
    std::string identity; // EAP identity, enterprise only
    bool fastTransition{false};
    bool fils{false};
    std::string mode; // interface VAP mode (station/ibss/mesh/...)
    std::string parentDevice; // configured parent radio, if any
  };

  /// One scanned BSS from operational state.
  struct WirelessScanResult {
    std::string interface;
    std::string bssid;
    std::string ssid; // empty = hidden / non-UTF-8
    std::uint32_t frequency{0}; // MHz
    std::uint32_t channel{0};
    std::string operatingFrequency; // identity suffix, e.g. FREQ_5GHZ
    std::optional<std::int32_t> signalDb;
    std::optional<std::int32_t> noiseDb;
    std::string security; // empty = unmapped (WEP/WPA1/...)
    std::vector<std::string> keyManagement;
    bool privacy{false};
    std::optional<std::uint32_t> beaconIntervalMs;
  };

  /// Association state of one wireless interface from operational data.
  /// `available` is false when the instance reports no wireless state
  /// for the interface (not a net80211 VAP, or no state reported).
  struct WirelessState {
    std::string interface;
    bool available{false};
    bool wpaSupplicantAvailable{false};
    std::string clientState; // identity suffix, e.g. AUTHENTICATED
    std::string wpaState; // raw wpa_supplicant state
    std::string ssid;
    std::string bssid;
    std::uint32_t frequency{0};
    std::uint32_t channel{0};
    std::string operatingFrequency;
    std::optional<std::int32_t> signalDb;
    std::optional<std::int32_t> noiseDb;
    std::optional<double> txRateMbps;
    std::string keyManagement;
    std::string pairwiseCipher;
    std::string groupCipher;
    std::string parentDevice;
    std::string operatingMode;
    std::string country; // kernel regdomain country
    std::optional<std::uint32_t> regdomainSku;
    std::vector<WirelessScanResult> scanResults;
    /// Long-tail state leaves (wireless/long-tail/state),
    /// flattened relative path -> value (e.g. "ampdu-tx",
    /// "desired-channel/channel", "tx-params[mode='ieee11a']/
    /// unicast-rate", "chan-list" entries comma-joined).
    /// Absent leaf = driver did not report it.
    std::map<std::string, std::string> longTail;
  };

  /// A change to one desired wireless network on one interface. With
  /// `remove`, the network entry (or, when `ssid` is empty, the whole
  /// wireless container) is deleted instead of set. Fields left unset
  /// are not touched, except that setting a network always sets ssid +
  /// security together (the schema requires both).
  struct WirelessEdit {
    std::string interface;
    std::string ssid;
    std::optional<std::string> security;
    std::optional<bool> enabled;
    std::optional<std::int32_t> priority;
    std::optional<bool> hidden;
    std::optional<std::string> bssid;
    std::vector<std::uint32_t> frequencies;
    std::optional<std::string> passphrase;
    std::optional<std::string> managementFrameProtection;
    // EAP (enterprise security modes).
    std::optional<std::string> eapMethod;
    std::optional<std::string> identity;
    std::optional<std::string> anonymousIdentity;
    std::optional<std::string> password;
    std::optional<std::string> phase2;
    std::optional<std::string> caCertificate;
    std::optional<std::string> clientCertificate;
    std::optional<std::string> privateKey;
    std::optional<std::string> privateKeyPassphrase;
    std::optional<std::string> domainSuffixMatch;
    std::optional<std::string> passwordKeystoreRef;
    std::optional<std::string> pin;
    std::optional<std::string> phase1;
    std::optional<std::string> pacFile;
    std::optional<std::string> keyId;
    // Network provisioning / AKM leaves.
    std::optional<std::string> passphraseKeystoreRef;
    std::optional<bool> fastTransition;
    std::optional<bool> proactiveKeyCaching;
    std::optional<bool> fils;
    std::optional<bool> wpsDisabled;
    std::optional<std::string> dppConnector;
    std::optional<std::string> dppCsign;
    std::optional<std::string> dppNetAccessKey;
    // Interface-level wireless leaves (ssid empty edits only these).
    // mode + parentDevice (+ macAddress/uniqueBssid) are the VAP
    // creation parameters: setting them on a new ieee80211
    // interface entry clones the wlan VAP on commit.
    std::optional<std::string> mode;
    std::optional<std::string> parentDevice;
    std::optional<std::string> macAddress;
    std::optional<bool> uniqueBssid;
    std::optional<std::string> vapBssid;
    std::optional<bool> beacons;
    std::optional<std::string> country;
    std::optional<std::string> roaming;
    std::optional<bool> powerSave;
    std::optional<bool> backgroundScan;
    std::optional<std::uint32_t> scanIntervalSeconds;
    std::optional<std::int32_t> bgscanThresholdDb;
    std::optional<std::uint32_t> bgscanShortIntervalSeconds;
    std::optional<std::uint32_t> bgscanLongIntervalSeconds;
    std::optional<std::int32_t> relativeRssi;
    /// Long-tail leaves (wireless/long-tail), field-structured
    /// like DomainFieldEdit: `longTail` maps a leaf path
    /// relative to the container (e.g. "ampdu-tx",
    /// "desired-channel/channel",
    /// "tx-params[mode='ieee11a']/unicast-rate",
    /// "wme-ac[ac='VO']/aifs", "wep-key[index='1']/key" with a
    /// base64 value) to its value; `longTailLists` maps a
    /// leaf-list name (chan-list, mac-acl-entry) to values to
    /// add; `removeLongTailFields` are relative paths to
    /// delete (removing a leaf does not revert the kernel --
    /// most long-tail ioctls have no unset). Paths are
    /// validated against the long-tail leaf allowlist before
    /// edit nodes are built.
    std::map<std::string, std::string> longTail;
    std::map<std::string, std::vector<std::string>> longTailLists;
    std::vector<std::string> removeLongTailFields;
    bool remove{false};
  };

  /// One usable channel of a parent radio (operational).
  struct WirelessRadioChannel {
    std::uint32_t frequency{0}; // MHz
    std::uint32_t channel{0};
    std::uint32_t flags{0};
    std::string operatingFrequency; // identity suffix, e.g. FREQ_5GHZ
    std::uint32_t widthMhz{0};
    std::optional<double> maxTxPowerDb;
  };

  /// One parent wireless radio (/stelleri-wireless:wireless/radio):
  /// configured leaves plus operational state, merged. The radio is
  /// not an interface; `vaps` are the wlanN interfaces cloned from
  /// it. Absent state fields mean the radio has no VAP to read
  /// net80211 ioctls through (or the driver did not answer).
  struct WirelessRadio {
    std::string name; // ath0, iwlwifi0, ...
    std::string driver;
    bool present{false};
    std::vector<std::string> vaps;
    std::vector<std::string> supportedModes;
    std::vector<std::string> bands; // identity suffixes
    std::vector<std::string> capabilities;
    std::vector<std::string> cryptoCapabilities;
    std::optional<std::uint32_t> driverCaps;
    std::optional<std::uint32_t> cryptoCaps;
    std::optional<std::uint32_t> htCaps;
    std::optional<std::uint32_t> vhtCaps;
    std::string country; // kernel regulatory country (state)
    std::optional<std::uint32_t> regdomainSku;
    std::optional<double> txPowerDb; // effective limit (state)
    std::optional<double> txPowerMaxDb; // user cap (state)
    bool channelsTruncated{false};
    std::vector<WirelessRadioChannel> channels;
    // Configured leaves (empty/unset when not configured).
    std::string configuredCountry;
    std::string configuredRegdomain;
    std::optional<double> configuredTxPowerMaxDb;
  };

  /// A change to one parent radio's configuration. With `remove`,
  /// the radio entry is deleted; `removeFields` deletes single
  /// leaves (country/regdomain/tx-power-max). Setting a radio that
  /// is not configured yet creates its entry.
  struct WirelessRadioEdit {
    std::string name;
    std::optional<std::string> country;
    std::optional<std::string> regdomain;
    std::optional<double> txPowerMaxDb;
    std::vector<std::string> removeFields;
    bool remove{false};
  };

} // namespace stelleri::client
