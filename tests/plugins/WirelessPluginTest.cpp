#include "SchemaMountSupport.hpp"
#include "core/SchemaContext.hpp"
#include "plugins/WirelessPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <algorithm>
#include <format>
#include <optional>

using namespace stelleri;

namespace {

class WirelessPluginTest : public ::testing::Test {
protected:
    SchemaContext schema{STELLERI_YANG_DIR};

    std::optional<libyang::DataNode> build(
        const std::vector<std::pair<std::string, std::string>>& leaves)
    {
        test::MountedScope scope(schema);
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
        return std::format("/ietf-interfaces:interfaces/interface[name='wlan0']/stelleri-wireless:wireless/network[ssid='{}']", ssid);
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
        {"/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless/country",
            "US"},
        {std::format("{}/ssid", base("Home")), "Home"},
        {std::format("{}/security", base("Home")), "WPA3_2_SAE_TRANSITION"},
        {std::format("{}/passphrase", base("Home")), "correct horse"},
        {std::format("{}/priority", base("Home")), "10"},
        {std::format("{}/hidden", base("Home")), "true"},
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
        {std::format("{}/ssid", base("Corp")), "Corp"},
        {std::format("{}/security", base("Corp")), "WPA2_ENTERPRISE"},
        {std::format("{}/eap/method", base("Corp")), "PEAP"},
        {std::format("{}/eap/identity", base("Corp")), "user@example.com"},
        {std::format("{}/eap/password", base("Corp")), "secret"},
        {std::format("{}/eap/ca-certificate", base("Corp")), "/etc/ssl/corp-ca.pem"},
        {std::format("{}/enabled", base("Corp")), "false"},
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
        {"/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless/roaming",
            "manual"},
        {"/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless/power-save",
            "true"},
        {"/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless/background-scan",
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
        {std::format("{}/ssid", base("Home")), "Home"},
        {std::format("{}/security", base("Home")), "OPEN"},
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
        = "/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/mode", wireless), "mesh"},
        {std::format("{}/parent-device", wireless), "iwn0"},
        {std::format("{}/scan-interval", wireless), "15"},
        {std::format("{}/roam-thresholds/signal-threshold-db", wireless), "-70"},
        {std::format("{}/roam-thresholds/relative-rssi", wireless), "5"},
        {std::format("{}/ssid", base("meshnet")), "meshnet"},
        {std::format("{}/security", base("meshnet")), "OPEN"},
        {std::format("{}/frequency", base("meshnet")), "5180"},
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
        = "/ietf-keystore:keystore/symmetric-keys" "/symmetric-key[name='home-psk']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", base("Home")), "Home"},
        {std::format("{}/security", base("Home")), "WPA2_PERSONAL"},
        {std::format("{}/passphrase-keystore-ref", base("Home")), "home-psk"},
        {std::format("{}/name", key), "home-psk"},
        {std::format("{}/key-format", key),
            "ietf-crypto-types:octet-string-key-format"},
        {std::format("{}/cleartext-symmetric-key", key), "Y29ycmVjdCBob3JzZQ=="},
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
        = "/ietf-keystore:keystore/symmetric-keys" "/symmetric-key[name='eap-pw']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", base("Corp")), "Corp"},
        {std::format("{}/security", base("Corp")), "WPA2_ENTERPRISE"},
        {std::format("{}/eap/method", base("Corp")), "PEAP"},
        {std::format("{}/eap/identity", base("Corp")), "paige"},
        {std::format("{}/eap/password-keystore-ref", base("Corp")), "eap-pw"},
        {std::format("{}/name", key), "eap-pw"},
        {std::format("{}/key-format", key),
            "ietf-crypto-types:octet-string-key-format"},
        // "hunter2" base64.
        {std::format("{}/cleartext-symmetric-key", key), "aHVudGVyMg=="},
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
        {std::format("{}/ssid", base("Home")), "Home"},
        {std::format("{}/security", base("Home")), "WPA2_PERSONAL"},
        {std::format("{}/passphrase-keystore-ref", base("Home")), "missing-psk"},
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
        {std::format("{}/name", radio), "iwlwifi0"},
        {std::format("{}/country", radio), "US"},
        {std::format("{}/tx-power-max", radio), "15.5"},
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
        = "/ietf-interfaces:interfaces/interface[name='wlan1']" "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan1']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/mode", wireless), "wds"},
        {std::format("{}/parent-device", wireless), "ath0"},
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
        = "/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/mode", wireless), "hostap"},
        {std::format("{}/hostap/channel", wireless), "36"},
        {std::format("{}/hostap/max-num-sta", wireless), "16"},
        {std::format("{}/ssid", base("placeholder")), "placeholder"},
        // 0xff 0xfe 'A' base64: a non-UTF-8 SSID.
        {std::format("{}/ssid-octets", base("placeholder")), "//5B"},
        {std::format("{}/security", base("placeholder")), "OPEN"},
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
        = "/ietf-keystore:keystore/asymmetric-keys" "/asymmetric-key[name='host-key']";
    const std::string symmetric
        = "/ietf-keystore:keystore/symmetric-keys" "/symmetric-key[name='key-pass']";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", base("Corp")), "Corp"},
        {std::format("{}/security", base("Corp")), "WPA2_ENTERPRISE"},
        {std::format("{}/eap/method", base("Corp")), "TLS"},
        {std::format("{}/eap/identity", base("Corp")), "host.example.com"},
        {std::format("{}/eap/asymmetric-key", base("Corp")), "host-key"},
        {std::format("{}/eap/certificate", base("Corp")), "host-cert"},
        {std::format("{}/eap/private-key-passphrase-keystore-ref", base("Corp")),
            "key-pass"},
        {std::format("{}/name", key), "host-key"},
        {std::format("{}/private-key-format", key),
            "ietf-crypto-types:one-asymmetric-key-format"},
        // DER SEQUENCE { INTEGER 1 } base64.
        {std::format("{}/cleartext-private-key", key), "MAMCAQE="},
        {std::format("{}/certificates/certificate[name='host-cert']/name", key),
            "host-cert"},
        {std::format("{}/certificates/certificate[name='host-cert']/cert-data", key),
            "MAYwBAICAQE="},
        {std::format("{}/name", symmetric), "key-pass"},
        {std::format("{}/key-format", symmetric),
            "ietf-crypto-types:octet-string-key-format"},
        {std::format("{}/cleartext-symmetric-key", symmetric), "a2V5LXBhc3M="},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    const auto& network = configs.at("wlan0").networks[0];
    EXPECT_EQ(network.asymmetricKeyRef.value_or(""), "host-key");
    EXPECT_EQ(network.privateKeyPem.value_or(""),
        "-----BEGIN PRIVATE KEY-----\nMAMCAQE=\n" "-----END PRIVATE KEY-----\n");
    EXPECT_EQ(network.clientCertificatePem.value_or(""),
        "-----BEGIN CERTIFICATE-----\nMAYwBAICAQE=\n" "-----END CERTIFICATE-----\n");
    EXPECT_EQ(network.privateKeyPassphrase.value_or(""), "key-pass");
}

TEST_F(WirelessPluginTest, MountedWirelessTraversal)
{
    // The same wireless configuration global and schema-mounted
    // below an enabled network instance is one physical VAP:
    // it collapses to one desired config and applies as a
    // no-op against itself (no kernel touch).
    const std::string mounted
        = "/ietf-network-instance:network-instances" "/network-instance[name='red']/vrf-root";
const std::string mountedNetwork = std::format("{}/ietf-interfaces:interfaces/interface[name='wlan0']/stelleri-wireless:wireless/network[ssid='Home']", mounted);
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", base("Home")), "Home"},
        {std::format("{}/security", base("Home")), "WPA2_PERSONAL"},
        {std::format("{}/passphrase", base("Home")), "correct horse"},
        {std::format("{}/ietf-interfaces:interfaces/interface[name='wlan0']/type", mounted),
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", mountedNetwork), "Home"},
        {std::format("{}/security", mountedNetwork), "WPA2_PERSONAL"},
        {std::format("{}/passphrase", mountedNetwork), "correct horse"},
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
        = "/ietf-network-instance:network-instances" "/network-instance[name='red']/vrf-root";
const std::string mountedNetwork = std::format("{}/ietf-interfaces:interfaces/interface[name='wlan2']/stelleri-wireless:wireless/network[ssid='Guest']", mounted);
    auto tree = build({
        {std::format("{}/ietf-interfaces:interfaces/interface[name='wlan2']/type", mounted),
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", mountedNetwork), "Guest"},
        {std::format("{}/security", mountedNetwork), "OPEN"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredConfigs(tree);
    ASSERT_EQ(configs.size(), 1U);
    EXPECT_EQ(configs.at("wlan2").networks[0].ssid, "Guest");

    // A disabled network instance contributes nothing.
    auto disabled = build({
        {"/ietf-network-instance:network-instances" "/network-instance[name='red']/enabled",
            "false"},
        {std::format("{}/ietf-interfaces:interfaces/interface[name='wlan2']/type", mounted),
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", mountedNetwork), "Guest"},
        {std::format("{}/security", mountedNetwork), "OPEN"},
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
        = "/ietf-network-instance:network-instances" "/network-instance[name='red']/vrf-root";
const std::string mountedNetwork = std::format("{}/ietf-interfaces:interfaces/interface[name='wlan0']/stelleri-wireless:wireless/network[ssid='Home']", mounted);
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", base("Home")), "Home"},
        {std::format("{}/security", base("Home")), "WPA2_PERSONAL"},
        {std::format("{}/passphrase", base("Home")), "correct horse"},
        {std::format("{}/ietf-interfaces:interfaces/interface[name='wlan0']/type", mounted),
            "iana-if-type:ieee80211"},
        {std::format("{}/ssid", mountedNetwork), "Home"},
        {std::format("{}/security", mountedNetwork), "WPA3_SAE"},
        {std::format("{}/passphrase", mountedNetwork), "correct horse"},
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
        = "/ietf-network-instance:network-instances" "/network-instance[name='red']/vrf-root";
    const std::string radio
        = "/stelleri-wireless:wireless/radio[name='ath0']";
    const std::string mountedRadio = std::format("{}/stelleri-wireless:wireless/radio[name='ath0']", mounted);
    auto tree = build({
        {std::format("{}/name", radio), "ath0"},
        {std::format("{}/country", radio), "US"},
        {std::format("{}/location", radio), "indoor"},
        {std::format("{}/ecm", radio), "true"},
        {std::format("{}/name", mountedRadio), "ath0"},
        {std::format("{}/country", mountedRadio), "US"},
        {std::format("{}/location", mountedRadio), "indoor"},
        {std::format("{}/ecm", mountedRadio), "true"},
    });
    ASSERT_TRUE(tree.has_value());
    const auto configs = WirelessPlugin::desiredRadioConfigs(tree);
    ASSERT_EQ(configs.size(), 1U);
    EXPECT_EQ(configs.at("ath0").location.value_or(""), "indoor");
    EXPECT_EQ(configs.at("ath0").ecm.value_or(false), true);
    WirelessPlugin plugin;
    EXPECT_TRUE(plugin.apply(tree, tree).has_value());

    auto conflict = build({
        {std::format("{}/name", radio), "ath0"},
        {std::format("{}/location", radio), "indoor"},
        {std::format("{}/name", mountedRadio), "ath0"},
        {std::format("{}/location", mountedRadio), "outdoor"},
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
        = "/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/mode", wireless), "hostap"},
        {std::format("{}/parent-device", wireless), "ath0"},
        {std::format("{}/hostap/channel", wireless), "36"},
        {std::format("{}/hostap/ht-capab", wireless), "HT40+"},
        {std::format("{}/hostap/ht-capab", wireless), "SHORT-GI-40"},
        {std::format("{}/hostap/vht-capab", wireless), "SHORT-GI-80"},
        {std::format("{}/hostap/eap-server", wireless), "true"},
        {std::format("{}/hostap/eap-user-file", wireless), "/etc/hostapd/eap_users"},
        {std::format("{}/hostap/server-certificate", wireless), "/etc/ssl/ap.pem"},
        {std::format("{}/hostap/private-key", wireless), "/etc/ssl/ap-key.pem"},
        {std::format("{}/hostap/mobility-domain", wireless), "a1b2"},
        {std::format("{}/hostap/nas-identifier", wireless), "ap1.example.com"},
        {std::format("{}/hostap/r0kh[mac='aa:bb:cc:dd:ee:01']/mac", wireless),
            "aa:bb:cc:dd:ee:01"},
        {std::format("{}/hostap/r0kh[mac='aa:bb:cc:dd:ee:01']/nas-id", wireless),
            "ap2.example.com"},
        {std::format("{}/hostap/r0kh[mac='aa:bb:cc:dd:ee:01']/key", wireless),
            "0123456789abcdef0123456789abcdef"},
        {std::format("{}/hostap/fils-realm", wireless), "example.com"},
        {std::format("{}/hostap/fils-cache-id", wireless), "1234"},
        {std::format("{}/hostap/dpp-configurator-connectivity", wireless), "sta-dpp"},
        {std::format("{}/ssid", base("Corp")), "Corp"},
        {std::format("{}/security", base("Corp")), "WPA3_ENTERPRISE"},
        {std::format("{}/fast-transition", base("Corp")), "true"},
        {std::format("{}/fils", base("Corp")), "true"},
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
        = "/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless";
const std::string lt = std::format("{}/long-tail", wireless);
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/mode", wireless), "tdma"},
        {std::format("{}/parent-device", wireless), "ath0"},
        {std::format("{}/ampdu-tx", lt), "true"},
        {std::format("{}/ampdu-rx", lt), "false"},
        {std::format("{}/ampdu-density", lt), "0.25"},
        {std::format("{}/ht-conf", lt), "ht40"},
        {std::format("{}/auth-mode", lt), "ieee8021x"},
        {std::format("{}/desired-channel/channel", lt), "36"},
        {std::format("{}/desired-channel/width", lt), "80"},
        {std::format("{}/desired-channel/mode", lt), "vht"},
        {std::format("{}/chan-list", lt), "36"},
        {std::format("{}/chan-list", lt), "40"},
        {std::format("{}/tdma-slot", lt), "1"},
        {std::format("{}/tdma-slot-count", lt), "4"},
        {std::format("{}/tx-power", lt), "12.5"},
        {std::format("{}/mac-acl-policy", lt), "allow"},
        {std::format("{}/mac-acl-entry", lt), "aa:bb:cc:dd:ee:ff"},
        {std::format("{}/tx-params[mode='ieee11a']/mode", lt), "ieee11a"},
        {std::format("{}/tx-params[mode='ieee11a']/unicast-rate", lt), "54.0"},
        {std::format("{}/roam-params[mode='ieee11ng']/mode", lt), "ieee11ng"},
        {std::format("{}/roam-params[mode='ieee11ng']/rssi", lt), "-70.0"},
        {std::format("{}/wme-ac[ac='VO']/ac", lt), "VO"},
        {std::format("{}/wme-ac[ac='VO']/aifs", lt), "2"},
        {std::format("{}/wep-key[index='1']/index", lt), "1"},
        {std::format("{}/wep-key[index='1']/key", lt), "MTIzNDU="}, // "12345"
        {std::format("{}/app-ie[frame-type='128']/frame-type", lt), "128"},
        {std::format("{}/app-ie[frame-type='128']/data", lt), "AQID"}, // 01 02 03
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
        = "/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-wireless:wireless";
    auto tree = build({
        {"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
            "iana-if-type:ieee80211"},
        {std::format("{}/long-tail/ampdu-tx", wireless), "true"}, // no ampdu-rx
    });
    ASSERT_TRUE(tree.has_value());
    WirelessPlugin plugin;
    auto applied = plugin.apply(tree, std::nullopt);
    ASSERT_FALSE(applied.has_value());
    EXPECT_NE(applied.error().message.find("ampdu"),
        std::string::npos);
}
