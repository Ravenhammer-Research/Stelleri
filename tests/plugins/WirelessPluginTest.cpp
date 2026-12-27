#include "core/SchemaContext.hpp"
#include "plugins/WirelessPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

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
    ASSERT_EQ(plugin.roots().size(), 1U);
    EXPECT_EQ(plugin.roots()[0], "/ietf-interfaces:interfaces");
}
