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
            if (!root) {
                auto node = schema.context().newPath(path, value);
                if (!node) {
                    return std::nullopt;
                }
                root = node;
            } else if (!root->newPath(path, value,
                           libyang::CreationOptions::Update)) {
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
    const auto& config = WirelessPlugin::desiredConfigs(tree).at("wlan0");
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
    const auto& config = WirelessPlugin::desiredConfigs(tree).at("wlan0");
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
    const auto& network
        = WirelessPlugin::desiredConfigs(tree).at("wlan0").networks[0];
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
    const auto& network
        = WirelessPlugin::desiredConfigs(tree).at("wlan0").networks[0];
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
    const auto& network
        = WirelessPlugin::desiredConfigs(tree).at("wlan0").networks[0];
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
    const auto& config = WirelessPlugin::desiredConfigs(tree).at("wlan1");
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
    const auto& config = WirelessPlugin::desiredConfigs(tree).at("wlan0");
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
    const auto& network
        = WirelessPlugin::desiredConfigs(tree).at("wlan0").networks[0];
    EXPECT_EQ(network.asymmetricKeyRef.value_or(""), "host-key");
    EXPECT_EQ(network.privateKeyPem.value_or(""),
        "-----BEGIN PRIVATE KEY-----\nMAMCAQE=\n"
        "-----END PRIVATE KEY-----\n");
    EXPECT_EQ(network.clientCertificatePem.value_or(""),
        "-----BEGIN CERTIFICATE-----\nMAYwBAICAQE=\n"
        "-----END CERTIFICATE-----\n");
    EXPECT_EQ(network.privateKeyPassphrase.value_or(""), "key-pass");
}
