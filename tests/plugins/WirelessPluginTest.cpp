#include "core/SchemaContext.hpp"
#include "plugins/WirelessPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <algorithm>
#include <optional>

using namespace stelleri;

namespace {

class WirelessPluginTest : public ::testing::Test {
protected:
    SchemaContext schema{STELLERI_YANG_DIR};

    std::optional<libyang::DataNode> build(
        const std::vector<std::pair<std::string, std::string>>& leaves)
    {
        std::optional<libyang::DataNode> root;
        for (const auto& [path, value] : leaves) {
            try {
                if (!root) {
                    root = schema.context().newPath(path, value);
                } else {
                    root->newPath(path, value, libyang::CreationOptions::Update);
                }
            } catch (const std::exception&) {
                return std::nullopt;
            }
        }
        return root;
    }

    static std::string base(const std::string& ssid)
    {
        return "/ietf-interfaces:interfaces/interface[name='wlan0']"
               "/stelleri-wireless:wireless/network[ssid='"
            + ssid + "']";
    }
};

} // namespace

TEST_F(WirelessPluginTest, NoWirelessConfiguration)
{
    EXPECT_TRUE(WirelessPlugin::desiredConfigs(std::nullopt).empty());
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_TRUE(WirelessPlugin::desiredConfigs(tree).empty());
}

TEST_F(WirelessPluginTest, PersonalNetworkTranslation)
{
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {"/ietf-interfaces:interfaces/interface[name='wlan0']"
         "/stelleri-wireless:wireless/country",
            "US"},
        {base("Home") + "/ssid", "Home"},
        {base("Home") + "/security", "WPA3_2_SAE_TRANSITION"},
        {base("Home") + "/passphrase", "correct horse"},
        {base("Home") + "/priority", "10"},
        {base("Home") + "/hidden", "true"},
    });
    ASSERT_TRUE(tree.has_value());

    const auto configs = WirelessPlugin::desiredConfigs(tree);
    ASSERT_EQ(configs.size(), 1U);
    const auto& config = configs.at("wlan0");
    EXPECT_EQ(config.country.value_or(""), "US");
    ASSERT_EQ(config.networks.size(), 1U);
    const auto& network = config.networks[0];
    EXPECT_EQ(network.ssid, "Home");
    EXPECT_EQ(network.security, "WPA3_2_SAE_TRANSITION");
    EXPECT_EQ(network.passphrase.value_or(""), "correct horse");
    EXPECT_EQ(network.priority, 10);
    EXPECT_TRUE(network.hidden);
    EXPECT_TRUE(network.enabled);
}

TEST_F(WirelessPluginTest, EnterpriseNetworkTranslation)
{
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Corp") + "/ssid", "Corp"},
        {base("Corp") + "/security", "WPA2_ENTERPRISE"},
        {base("Corp") + "/eap/method", "PEAP"},
        {base("Corp") + "/eap/identity", "user@example.com"},
        {base("Corp") + "/eap/password", "secret"},
        {base("Corp") + "/eap/ca-certificate", "/etc/ssl/corp-ca.pem"},
        {base("Corp") + "/enabled", "false"},
    });
    ASSERT_TRUE(tree.has_value());

    const auto configs = WirelessPlugin::desiredConfigs(tree);
    ASSERT_EQ(configs.at("wlan0").networks.size(), 1U);
    const auto& network = configs.at("wlan0").networks[0];
    EXPECT_EQ(network.eapMethod, "PEAP");
    EXPECT_EQ(network.identity.value_or(""), "user@example.com");
    EXPECT_EQ(network.password.value_or(""), "secret");
    EXPECT_EQ(network.caCertificate.value_or(""), "/etc/ssl/corp-ca.pem");
    EXPECT_FALSE(network.enabled);
    EXPECT_FALSE(network.passphrase.has_value());
}

TEST_F(WirelessPluginTest, InterfaceLeavesTranslation)
{
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {"/ietf-interfaces:interfaces/interface[name='wlan0']"
         "/stelleri-wireless:wireless/roaming",
            "manual"},
        {"/ietf-interfaces:interfaces/interface[name='wlan0']"
         "/stelleri-wireless:wireless/power-save",
            "true"},
        {"/ietf-interfaces:interfaces/interface[name='wlan0']"
         "/stelleri-wireless:wireless/background-scan",
            "false"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& config = configs.at("wlan0");
    EXPECT_EQ(config.roaming, "manual");
    EXPECT_EQ(config.powerSave.value_or(false), true);
    EXPECT_EQ(config.backgroundScan.value_or(true), false);
    EXPECT_TRUE(config.networks.empty());
}

TEST_F(WirelessPluginTest, ApplyWithoutChangeIsNoop)
{
    // Same candidate and running: apply must not touch the kernel or
    // wpa_supplicant (this test host has neither wlan0 nor a control
    // socket, so any attempt would fail the commit).
    WirelessPlugin plugin;
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Home") + "/ssid", "Home"},
        {base("Home") + "/security", "OPEN"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_TRUE(plugin.apply(tree, tree).has_value());
    EXPECT_TRUE(plugin.apply(std::nullopt, std::nullopt).has_value());
}

TEST_F(WirelessPluginTest, RootsCoverInterfaces)
{
    WirelessPlugin plugin;
    EXPECT_EQ(plugin.name(), "wireless");
    ASSERT_EQ(plugin.roots().size(), 5U);
    EXPECT_EQ(plugin.roots()[0], "/ietf-interfaces:interfaces");
    EXPECT_EQ(plugin.roots()[1],
        "/ietf-network-instance:network-instances");
    EXPECT_EQ(plugin.roots()[2], "/stelleri-wireless:wireless");
    EXPECT_EQ(plugin.roots()[3], "/ietf-keystore:keystore");
    EXPECT_EQ(plugin.roots()[4], "/ietf-truststore:truststore");
}

TEST_F(WirelessPluginTest, VapModeParentAndRoamTranslation)
{
    const std::string wireless
        = "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {wireless + "/mode", "mesh"},
        {wireless + "/parent-device", "iwn0"},
        {wireless + "/scan-interval", "15"},
        {wireless + "/roam-thresholds/signal-threshold-db", "-70"},
        {wireless + "/roam-thresholds/relative-rssi", "5"},
        {base("meshnet") + "/ssid", "meshnet"},
        {base("meshnet") + "/security", "OPEN"},
        {base("meshnet") + "/frequency", "5180"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& config = configs.at("wlan0");
    EXPECT_EQ(config.mode, "mesh");
    EXPECT_EQ(config.parentDevice.value_or(""), "iwn0");
    EXPECT_EQ(config.scanIntervalSeconds.value_or(0), 15U);
    EXPECT_EQ(config.bgscanThresholdDb.value_or(0), -70);
    EXPECT_EQ(config.relativeRssi.value_or(0), 5);
}

TEST_F(WirelessPluginTest, KeystorePassphraseRefResolved)
{
    // ietf-keystore is registered/implemented in SchemaContext, so
    // the central symmetric key exists in the same tree and the
    // passphrase-keystore-ref leafref resolves to its cleartext
    // octet-string bytes ("correct horse", base64 in the tree).
    const std::string key
        = "/ietf-keystore:keystore/symmetric-keys"
          "/symmetric-key[name='home-psk']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Home") + "/ssid", "Home"},
        {base("Home") + "/security", "WPA2_PERSONAL"},
        {base("Home") + "/passphrase-keystore-ref", "home-psk"},
        {key + "/name", "home-psk"},
        {key + "/key-format",
            "ietf-crypto-types:octet-string-key-format"},
        {key + "/cleartext-symmetric-key", "Y29ycmVjdCBob3JzZQ=="},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& network = configs.at("wlan0").networks[0];
    EXPECT_EQ(network.passphraseKeystoreRef.value_or(""), "home-psk");
    EXPECT_EQ(network.passphrase.value_or(""), "correct horse");
}

TEST_F(WirelessPluginTest, KeystorePasswordRefResolved)
{
    const std::string key
        = "/ietf-keystore:keystore/symmetric-keys"
          "/symmetric-key[name='eap-pw']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Corp") + "/ssid", "Corp"},
        {base("Corp") + "/security", "WPA2_ENTERPRISE"},
        {base("Corp") + "/eap/method", "PEAP"},
        {base("Corp") + "/eap/identity", "paige"},
        {base("Corp") + "/eap/password-keystore-ref", "eap-pw"},
        {key + "/name", "eap-pw"},
        {key + "/key-format",
            "ietf-crypto-types:octet-string-key-format"},
        // "hunter2" base64.
        {key + "/cleartext-symmetric-key", "aHVudGVyMg=="},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& network = configs.at("wlan0").networks[0];
    EXPECT_EQ(network.passwordKeystoreRef.value_or(""), "eap-pw");
    EXPECT_EQ(network.password.value_or(""), "hunter2");
}

TEST_F(WirelessPluginTest, KeystoreRefUnresolvedStaysUnresolved)
{
    // A reference whose key is absent (or not a cleartext
    // octet-string key) must survive translation unresolved so
    // the encoder fails naming it, never as an empty passphrase.
    // (In a validated datastore the leafref itself rejects the
    // dangling reference; desiredConfigs also runs on candidate
    // trees, so it must not invent a secret either way.)
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Home") + "/ssid", "Home"},
        {base("Home") + "/security", "WPA2_PERSONAL"},
        {base("Home") + "/passphrase-keystore-ref", "missing-psk"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& network = configs.at("wlan0").networks[0];
    EXPECT_EQ(network.passphraseKeystoreRef.value_or(""), "missing-psk");
    EXPECT_FALSE(network.passphrase.has_value());
}

TEST_F(WirelessPluginTest, KeystoreIsAnApplyRoot)
{
    // Rotating a referenced key changes no wireless leaf; the
    // keystore root is what re-runs apply() for the rotation.
    WirelessPlugin plugin;
    const auto roots = plugin.roots();
    EXPECT_NE(std::find(roots.begin(), roots.end(),
                  "/ietf-keystore:keystore"),
        roots.end());
}

TEST_F(WirelessPluginTest, RadioConfigTranslation)
{
    const std::string radio
        = "/stelleri-wireless:wireless/radio[name='iwlwifi0']";
    auto tree = build({
        {radio + "/name", "iwlwifi0"},
        {radio + "/country", "US"},
        {radio + "/tx-power-max", "15.5"},
        {"/stelleri-wireless:wireless/radio[name='ath0']/name", "ath0"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredRadioConfigs(tree);
    ASSERT_EQ(configs.size(), 2U);
    EXPECT_EQ(configs.at("iwlwifi0").country.value_or(""), "US");
    EXPECT_EQ(configs.at("iwlwifi0").txPowerMaxDb.value_or(0), 15.5);
    EXPECT_TRUE(configs.at("ath0").empty());
    EXPECT_TRUE(
        WirelessPlugin::desiredRadioConfigs(std::nullopt).empty());

    // Unchanged radio config applies as a no-op (no kernel touch).
    WirelessPlugin plugin;
    EXPECT_TRUE(plugin.apply(tree, tree).has_value());
}

TEST_F(WirelessPluginTest, VapParentLeafrefAndWdsMode)
{
    const std::string wireless
        = "/ietf-interfaces:interfaces/interface[name='wlan1']"
          "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan1']/type",
            "iana-if-type:ieee80211"},
        {wireless + "/mode", "wds"},
        {wireless + "/parent-device", "ath0"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& config = configs.at("wlan1");
    EXPECT_EQ(config.mode, "wds");
    EXPECT_EQ(config.parentDevice.value_or(""), "ath0");
}

TEST_F(WirelessPluginTest, SsidOctetsAndHostapTranslation)
{
    const std::string wireless
        = "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {wireless + "/mode", "hostap"},
        {wireless + "/hostap/channel", "36"},
        {wireless + "/hostap/max-num-sta", "16"},
        {base("placeholder") + "/ssid", "placeholder"},
        // 0xff 0xfe 'A' base64: a non-UTF-8 SSID.
        {base("placeholder") + "/ssid-octets", "//5B"},
        {base("placeholder") + "/security", "OPEN"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& config = configs.at("wlan0");
    EXPECT_EQ(config.mode, "hostap");
    ASSERT_TRUE(config.hostap.has_value());
    EXPECT_EQ(config.hostap->channel.value_or(0), 36U);
    EXPECT_EQ(config.hostap->maxNumSta.value_or(0), 16U);
    ASSERT_EQ(config.networks.size(), 1U);
    EXPECT_EQ(config.networks[0].ssidOctets.value_or(""),
        std::string("\xff\xfe" "A", 3));
}

TEST_F(WirelessPluginTest, KeystoreAsymmetricRefResolved)
{
    const std::string key
        = "/ietf-keystore:keystore/asymmetric-keys"
          "/asymmetric-key[name='host-key']";
    const std::string symmetric
        = "/ietf-keystore:keystore/symmetric-keys"
          "/symmetric-key[name='key-pass']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Corp") + "/ssid", "Corp"},
        {base("Corp") + "/security", "WPA2_ENTERPRISE"},
        {base("Corp") + "/eap/method", "TLS"},
        {base("Corp") + "/eap/identity", "host.example.com"},
        {base("Corp") + "/eap/asymmetric-key", "host-key"},
        {base("Corp") + "/eap/certificate", "host-cert"},
        {base("Corp") + "/eap/private-key-passphrase-keystore-ref",
            "key-pass"},
        {key + "/name", "host-key"},
        {key + "/private-key-format",
            "ietf-crypto-types:one-asymmetric-key-format"},
        // DER SEQUENCE { INTEGER 1 } base64.
        {key + "/cleartext-private-key", "MAMCAQE="},
        {key + "/certificates/certificate[name='host-cert']/name",
            "host-cert"},
        {key + "/certificates/certificate[name='host-cert']/cert-data",
            "MAYwBAICAQE="},
        {symmetric + "/name", "key-pass"},
        {symmetric + "/key-format",
            "ietf-crypto-types:octet-string-key-format"},
        {symmetric + "/cleartext-symmetric-key", "a2V5LXBhc3M="},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& network = configs.at("wlan0").networks[0];
    EXPECT_EQ(network.asymmetricKeyRef.value_or(""), "host-key");
    EXPECT_EQ(network.privateKeyPem.value_or(""),
        "-----BEGIN PRIVATE KEY-----\nMAMCAQE=\n"
        "-----END PRIVATE KEY-----\n");
    EXPECT_EQ(network.clientCertificatePem.value_or(""),
        "-----BEGIN CERTIFICATE-----\nMAYwBAICAQE=\n"
        "-----END CERTIFICATE-----\n");
    EXPECT_EQ(network.privateKeyPassphrase.value_or(""), "key-pass");
}

TEST_F(WirelessPluginTest, MountedWirelessTraversal)
{
    // The same wireless configuration global and schema-mounted
    // below an enabled network instance is one physical VAP:
    // it collapses to one desired config and applies as a
    // no-op against itself (no kernel touch).
    const std::string mounted
        = "/ietf-network-instance:network-instances"
          "/network-instance[name='red']/vrf-root";
    const std::string mountedNetwork = mounted
        + "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless/network[ssid='Home']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Home") + "/ssid", "Home"},
        {base("Home") + "/security", "WPA2_PERSONAL"},
        {base("Home") + "/passphrase", "correct horse"},
        {mounted
                + "/ietf-interfaces:interfaces"
                  "/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {mountedNetwork + "/ssid", "Home"},
        {mountedNetwork + "/security", "WPA2_PERSONAL"},
        {mountedNetwork + "/passphrase", "correct horse"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    ASSERT_EQ(configs.size(), 1U);
    ASSERT_EQ(configs.at("wlan0").networks.size(), 1U);
    WirelessPlugin plugin;
    EXPECT_TRUE(plugin.apply(tree, tree).has_value());
}

TEST_F(WirelessPluginTest, MountedOnlyAndDisabledInstance)
{
    const std::string mounted
        = "/ietf-network-instance:network-instances"
          "/network-instance[name='red']/vrf-root";
    const std::string mountedNetwork = mounted
        + "/ietf-interfaces:interfaces/interface[name='wlan2']"
          "/stelleri-wireless:wireless/network[ssid='Guest']";
    auto tree = build({
        {mounted
                + "/ietf-interfaces:interfaces"
                  "/interface[name='wlan2']/type",
            "iana-if-type:ieee80211"},
        {mountedNetwork + "/ssid", "Guest"},
        {mountedNetwork + "/security", "OPEN"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    ASSERT_EQ(configs.size(), 1U);
    EXPECT_EQ(configs.at("wlan2").networks[0].ssid, "Guest");

    // A disabled network instance contributes nothing.
    auto disabled = build({
        {"/ietf-network-instance:network-instances"
         "/network-instance[name='red']/enabled",
            "false"},
        {mounted
                + "/ietf-interfaces:interfaces"
                  "/interface[name='wlan2']/type",
            "iana-if-type:ieee80211"},
        {mountedNetwork + "/ssid", "Guest"},
        {mountedNetwork + "/security", "OPEN"},
    });
    ASSERT_TRUE(disabled.has_value());
    EXPECT_TRUE(WirelessPlugin::desiredConfigs(disabled).empty());
}

TEST_F(WirelessPluginTest, MountedConflictRejectedBeforeKernel)
{
    // Global and mounted definitions of one VAP that differ are
    // an apply error naming the conflict, before any kernel
    // state is touched (apply against an empty running tree
    // would otherwise try to clone/apply wlan0).
    const std::string mounted
        = "/ietf-network-instance:network-instances"
          "/network-instance[name='red']/vrf-root";
    const std::string mountedNetwork = mounted
        + "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless/network[ssid='Home']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {base("Home") + "/ssid", "Home"},
        {base("Home") + "/security", "WPA2_PERSONAL"},
        {base("Home") + "/passphrase", "correct horse"},
        {mounted
                + "/ietf-interfaces:interfaces"
                  "/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {mountedNetwork + "/ssid", "Home"},
        {mountedNetwork + "/security", "WPA3_SAE"},
        {mountedNetwork + "/passphrase", "correct horse"},
    });
    ASSERT_TRUE(tree.has_value());
    WirelessPlugin plugin;
    auto applied = plugin.apply(tree, std::nullopt);
    ASSERT_FALSE(applied.has_value());
    EXPECT_NE(applied.error().message.find("conflicting wireless"),
        std::string::npos);
    EXPECT_NE(applied.error().message.find("wlan0"),
        std::string::npos);
}

TEST_F(WirelessPluginTest, MountedRadioTraversalAndConflict)
{
    const std::string mounted
        = "/ietf-network-instance:network-instances"
          "/network-instance[name='red']/vrf-root";
    const std::string radio
        = "/stelleri-wireless:wireless/radio[name='ath0']";
    const std::string mountedRadio
        = mounted + "/stelleri-wireless:wireless/radio[name='ath0']";
    auto tree = build({
        {radio + "/name", "ath0"},
        {radio + "/country", "US"},
        {radio + "/location", "indoor"},
        {radio + "/ecm", "true"},
        {mountedRadio + "/name", "ath0"},
        {mountedRadio + "/country", "US"},
        {mountedRadio + "/location", "indoor"},
        {mountedRadio + "/ecm", "true"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredRadioConfigs(tree);
    ASSERT_EQ(configs.size(), 1U);
    EXPECT_EQ(configs.at("ath0").location.value_or(""), "indoor");
    EXPECT_EQ(configs.at("ath0").ecm.value_or(false), true);
    WirelessPlugin plugin;
    EXPECT_TRUE(plugin.apply(tree, tree).has_value());

    auto conflict = build({
        {radio + "/name", "ath0"},
        {radio + "/location", "indoor"},
        {mountedRadio + "/name", "ath0"},
        {mountedRadio + "/location", "outdoor"},
    });
    ASSERT_TRUE(conflict.has_value());
    auto applied = plugin.apply(conflict, std::nullopt);
    ASSERT_FALSE(applied.has_value());
    EXPECT_NE(applied.error().message.find("conflicting wireless radio"),
        std::string::npos);
}

TEST_F(WirelessPluginTest, HostapFtFilsDppEapServerTranslation)
{
    const std::string wireless
        = "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {wireless + "/mode", "hostap"},
        {wireless + "/parent-device", "ath0"},
        {wireless + "/hostap/channel", "36"},
        {wireless + "/hostap/ht-capab", "HT40+"},
        {wireless + "/hostap/ht-capab", "SHORT-GI-40"},
        {wireless + "/hostap/vht-capab", "SHORT-GI-80"},
        {wireless + "/hostap/eap-server", "true"},
        {wireless + "/hostap/eap-user-file", "/etc/hostapd/eap_users"},
        {wireless + "/hostap/server-certificate", "/etc/ssl/ap.pem"},
        {wireless + "/hostap/private-key", "/etc/ssl/ap-key.pem"},
        {wireless + "/hostap/mobility-domain", "a1b2"},
        {wireless + "/hostap/nas-identifier", "ap1.example.com"},
        {wireless + "/hostap/r0kh[mac='aa:bb:cc:dd:ee:01']/mac",
            "aa:bb:cc:dd:ee:01"},
        {wireless + "/hostap/r0kh[mac='aa:bb:cc:dd:ee:01']/nas-id",
            "ap2.example.com"},
        {wireless + "/hostap/r0kh[mac='aa:bb:cc:dd:ee:01']/key",
            "0123456789abcdef0123456789abcdef"},
        {wireless + "/hostap/fils-realm", "example.com"},
        {wireless + "/hostap/fils-cache-id", "1234"},
        {wireless + "/hostap/dpp-configurator-connectivity", "sta-dpp"},
        {base("Corp") + "/ssid", "Corp"},
        {base("Corp") + "/security", "WPA3_ENTERPRISE"},
        {base("Corp") + "/fast-transition", "true"},
        {base("Corp") + "/fils", "true"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& config = configs.at("wlan0");
    ASSERT_TRUE(config.hostap.has_value());
    const auto& hostap = *config.hostap;
    auto htCapab = hostap.htCapab;
    std::sort(htCapab.begin(), htCapab.end());
    EXPECT_EQ(htCapab,
        (std::vector<std::string>{"HT40+", "SHORT-GI-40"}));
    EXPECT_EQ(hostap.vhtCapab,
        (std::vector<std::string>{"SHORT-GI-80"}));
    EXPECT_EQ(hostap.eapServer.value_or(false), true);
    EXPECT_EQ(hostap.eapUserFile.value_or(""),
        "/etc/hostapd/eap_users");
    EXPECT_EQ(hostap.eapServerCertificate.value_or(""),
        "/etc/ssl/ap.pem");
    EXPECT_EQ(hostap.mobilityDomain.value_or(""), "a1b2");
    ASSERT_EQ(hostap.r0kh.size(), 1U);
    EXPECT_EQ(hostap.r0kh[0].id, "ap2.example.com");
    EXPECT_EQ(hostap.filsRealm.value_or(""), "example.com");
    EXPECT_EQ(hostap.filsCacheId.value_or(""), "1234");
    EXPECT_EQ(hostap.dppConfiguratorConnectivity.value_or(""),
        "sta-dpp");
    ASSERT_EQ(config.networks.size(), 1U);
    EXPECT_TRUE(config.networks[0].fastTransition);
    EXPECT_TRUE(config.networks[0].fils);
}

TEST_F(WirelessPluginTest, LongTailTranslationAndTdmaMode)
{
    const std::string wireless
        = "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless";
    const std::string lt = wireless + "/long-tail";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {wireless + "/mode", "tdma"},
        {wireless + "/parent-device", "ath0"},
        {lt + "/ampdu-tx", "true"},
        {lt + "/ampdu-rx", "false"},
        {lt + "/ampdu-density", "0.25"},
        {lt + "/ht-conf", "ht40"},
        {lt + "/auth-mode", "ieee8021x"},
        {lt + "/desired-channel/channel", "36"},
        {lt + "/desired-channel/width", "80"},
        {lt + "/desired-channel/mode", "vht"},
        {lt + "/chan-list", "36"},
        {lt + "/chan-list", "40"},
        {lt + "/tdma-slot", "1"},
        {lt + "/tdma-slot-count", "4"},
        {lt + "/tx-power", "12.5"},
        {lt + "/mac-acl-policy", "allow"},
        {lt + "/mac-acl-entry", "aa:bb:cc:dd:ee:ff"},
        {lt + "/tx-params[mode='ieee11a']/mode", "ieee11a"},
        {lt + "/tx-params[mode='ieee11a']/unicast-rate", "54.0"},
        {lt + "/roam-params[mode='ieee11ng']/mode", "ieee11ng"},
        {lt + "/roam-params[mode='ieee11ng']/rssi", "-70.0"},
        {lt + "/wme-ac[ac='VO']/ac", "VO"},
        {lt + "/wme-ac[ac='VO']/aifs", "2"},
        {lt + "/wep-key[index='1']/index", "1"},
        {lt + "/wep-key[index='1']/key", "MTIzNDU="}, // "12345"
        {lt + "/app-ie[frame-type='128']/frame-type", "128"},
        {lt + "/app-ie[frame-type='128']/data", "AQID"}, // 01 02 03
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    ASSERT_EQ(configs.size(), 1U);
    const auto& config = configs.at("wlan0");
    EXPECT_EQ(config.mode, "tdma");
    const auto& tail = config.longTail;
    EXPECT_EQ(tail.ampduTx, true);
    EXPECT_EQ(tail.ampduRx, false);
    EXPECT_EQ(tail.ampduDensityUs, 0.25);
    EXPECT_EQ(tail.htConf, "ht40");
    EXPECT_EQ(tail.authMode, "8021x");
    ASSERT_TRUE(tail.desiredChannel.has_value());
    EXPECT_EQ(tail.desiredChannel->channel, 36u);
    EXPECT_EQ(tail.desiredChannel->widthMhz, 80u);
    EXPECT_EQ(tail.desiredChannel->mode, "vht");
    ASSERT_TRUE(tail.chanList.has_value());
    EXPECT_EQ(*tail.chanList, (std::vector<std::uint32_t>{36, 40}));
    EXPECT_EQ(tail.tdmaSlot, 1u);
    EXPECT_EQ(tail.tdmaSlotCount, 4u);
    EXPECT_EQ(tail.txPowerDbm, 12.5);
    EXPECT_EQ(tail.macAclPolicy, "allow");
    ASSERT_TRUE(tail.macAclEntries.has_value());
    EXPECT_EQ(*tail.macAclEntries,
        (std::vector<std::string>{"aa:bb:cc:dd:ee:ff"}));
    ASSERT_EQ(tail.txParams.size(), 1U);
    EXPECT_EQ(tail.txParams[0].mode, "11a");
    EXPECT_EQ(tail.txParams[0].unicastRateMbps, 54.0);
    ASSERT_EQ(tail.roamParams.size(), 1U);
    EXPECT_EQ(tail.roamParams[0].mode, "11ng");
    EXPECT_EQ(tail.roamParams[0].rssiDbm, -70.0);
    ASSERT_EQ(tail.wmeAcs.size(), 1U);
    EXPECT_EQ(tail.wmeAcs[0].ac, "VO");
    EXPECT_EQ(tail.wmeAcs[0].aifs, 2u);
    ASSERT_EQ(tail.wepKeys.size(), 1U);
    EXPECT_EQ(tail.wepKeys[0].key, "12345");
    ASSERT_EQ(tail.appIes.size(), 1U);
    EXPECT_EQ(tail.appIes[0].data, std::string("\x01\x02\x03", 3));
    EXPECT_FALSE(config.empty());
}

TEST_F(WirelessPluginTest, LongTailInvalidCombinationRejectedBeforeKernel)
{
    const std::string wireless
        = "/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {wireless + "/long-tail/ampdu-tx", "true"}, // no ampdu-rx
    });
    ASSERT_TRUE(tree.has_value());
    WirelessPlugin plugin;
    auto applied = plugin.apply(tree, std::nullopt);
    ASSERT_FALSE(applied.has_value());
    EXPECT_NE(applied.error().message.find("ampdu"),
        std::string::npos);
}
