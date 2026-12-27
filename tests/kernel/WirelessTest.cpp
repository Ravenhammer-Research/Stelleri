#include "kernel/Wireless.hpp"

#include <gtest/gtest.h>
#include <net80211/ieee80211_ioctl.h>

#include <cstring>
#include <map>

using namespace stelleri::kernel;

namespace {

std::map<std::string, std::string> fieldMap(const WirelessNetwork& network)
{
    auto fields = wpaNetworkFields(network);
    EXPECT_TRUE(fields.has_value()) << (fields ? "" : fields.error().message);
    std::map<std::string, std::string> result;
    if (fields) {
        for (const auto& [name, value] : *fields) {
            result[name] = value;
        }
    }
    return result;
}

WirelessNetwork personalNetwork(const std::string& security)
{
    WirelessNetwork network;
    network.ssid = "Home Net";
    network.security = security;
    network.passphrase = "correct horse";
    return network;
}

} // namespace

TEST(WirelessTest, Wpa2PersonalFields)
{
    const auto fields = fieldMap(personalNetwork("WPA2_PERSONAL"));
    EXPECT_EQ(fields.at("ssid"), "\"Home Net\"");
    EXPECT_EQ(fields.at("key_mgmt"), "WPA-PSK");
    EXPECT_EQ(fields.at("proto"), "RSN");
    EXPECT_EQ(fields.at("pairwise"), "CCMP");
    EXPECT_EQ(fields.at("psk"), "\"correct horse\"");
    EXPECT_EQ(fields.at("ieee80211w"), "0");
    EXPECT_EQ(fields.count("sae_password"), 0U);
}

TEST(WirelessTest, Wpa3SaeAndTransitionFields)
{
    const auto sae = fieldMap(personalNetwork("WPA3_SAE"));
    EXPECT_EQ(sae.at("key_mgmt"), "SAE");
    EXPECT_EQ(sae.at("ieee80211w"), "2");
    EXPECT_EQ(sae.at("sae_password"), "\"correct horse\"");

    const auto transition = fieldMap(personalNetwork("WPA3_2_SAE_TRANSITION"));
    EXPECT_EQ(transition.at("key_mgmt"), "SAE WPA-PSK");
    EXPECT_EQ(transition.at("ieee80211w"), "2");
}

TEST(WirelessTest, OpenAndEnhancedOpenFields)
{
    WirelessNetwork open;
    open.ssid = "Cafe";
    open.security = "OPEN";
    EXPECT_EQ(fieldMap(open).at("key_mgmt"), "NONE");

    WirelessNetwork owe;
    owe.ssid = "Cafe";
    owe.security = "ENHANCED_OPEN";
    const auto fields = fieldMap(owe);
    EXPECT_EQ(fields.at("key_mgmt"), "OWE");
    EXPECT_EQ(fields.at("ieee80211w"), "2");
}

TEST(WirelessTest, EnterprisePeapFields)
{
    WirelessNetwork network;
    network.ssid = "Corp";
    network.security = "WPA2_ENTERPRISE";
    network.eapMethod = "PEAP";
    network.identity = "user@example.com";
    network.anonymousIdentity = "anonymous@example.com";
    network.password = "secret";
    network.caCertificate = "/etc/ssl/corp-ca.pem";
    const auto fields = fieldMap(network);
    EXPECT_EQ(fields.at("key_mgmt"), "WPA-EAP");
    EXPECT_EQ(fields.at("eap"), "PEAP");
    EXPECT_EQ(fields.at("identity"), "\"user@example.com\"");
    EXPECT_EQ(fields.at("anonymous_identity"), "\"anonymous@example.com\"");
    EXPECT_EQ(fields.at("phase2"), "\"auth=MSCHAPV2\"");
    EXPECT_EQ(fields.at("ca_cert"), "\"/etc/ssl/corp-ca.pem\"");
    EXPECT_EQ(fields.at("ieee80211w"), "1");
}

TEST(WirelessTest, EnterpriseTlsNeedsCertificates)
{
    WirelessNetwork network;
    network.ssid = "Corp";
    network.security = "WPA3_ENTERPRISE";
    network.eapMethod = "TLS";
    network.identity = "host.example.com";
    EXPECT_FALSE(wpaNetworkFields(network).has_value());
    network.clientCertificate = "/etc/ssl/host.pem";
    network.privateKey = "/etc/ssl/host.key";
    const auto fields = fieldMap(network);
    EXPECT_EQ(fields.at("client_cert"), "\"/etc/ssl/host.pem\"");
    EXPECT_EQ(fields.at("private_key"), "\"/etc/ssl/host.key\"");
    EXPECT_EQ(fields.count("password"), 0U);
    EXPECT_EQ(fields.at("ieee80211w"), "2");
}

TEST(WirelessTest, InvalidNetworksRejected)
{
    WirelessNetwork shortPassphrase = personalNetwork("WPA2_PERSONAL");
    shortPassphrase.passphrase = "short";
    EXPECT_FALSE(wpaNetworkFields(shortPassphrase).has_value());

    WirelessNetwork eapOnPersonal = personalNetwork("WPA2_PERSONAL");
    eapOnPersonal.eapMethod = "PEAP";
    EXPECT_FALSE(wpaNetworkFields(eapOnPersonal).has_value());

    WirelessNetwork passphraseOnOpen;
    passphraseOnOpen.ssid = "Cafe";
    passphraseOnOpen.security = "OPEN";
    passphraseOnOpen.passphrase = "correct horse";
    EXPECT_FALSE(wpaNetworkFields(passphraseOnOpen).has_value());

    WirelessNetwork newlineSsid = personalNetwork("WPA2_PERSONAL");
    newlineSsid.ssid = "Home\nNet";
    EXPECT_FALSE(wpaNetworkFields(newlineSsid).has_value());

    WirelessNetwork badBssid = personalNetwork("WPA2_PERSONAL");
    badBssid.bssid = "not-a-mac";
    EXPECT_FALSE(wpaNetworkFields(badBssid).has_value());

    WirelessNetwork unknown = personalNetwork("WEP");
    EXPECT_FALSE(wpaNetworkFields(unknown).has_value());
}

TEST(WirelessTest, QuoteEscapes)
{
    EXPECT_EQ(wpaQuote("plain"), "\"plain\"");
    EXPECT_EQ(wpaQuote("a\"b\\c"), "\"a\\\"b\\\\c\"");
}

TEST(WirelessTest, ParseStatusCompleted)
{
    auto state = parseWpaStatus(
        "bssid=aa:bb:cc:dd:ee:ff\n"
        "freq=5180\n"
        "ssid=Home Net\n"
        "id=0\n"
        "mode=station\n"
        "pairwise_cipher=CCMP\n"
        "group_cipher=CCMP\n"
        "key_mgmt=WPA2-PSK\n"
        "wpa_state=COMPLETED\n"
        "address=11:22:33:44:55:66\n");
    ASSERT_TRUE(state.has_value());
    EXPECT_TRUE(state->wpaSupplicantAvailable);
    EXPECT_EQ(state->clientState, "AUTHENTICATED");
    EXPECT_EQ(state->ssid.value_or(""), "Home Net");
    EXPECT_EQ(state->bssid.value_or(""), "aa:bb:cc:dd:ee:ff");
    EXPECT_EQ(state->frequency, 5180U);
    EXPECT_EQ(state->channel, 36U);
    EXPECT_EQ(state->operatingFrequency, "FREQ_5GHZ");
    EXPECT_EQ(state->keyManagement, "WPA2-PSK");
}

TEST(WirelessTest, ParseStatusDisconnectedClearsAssociation)
{
    auto state = parseWpaStatus(
        "ssid=Home Net\nwpa_state=DISCONNECTED\n");
    ASSERT_TRUE(state.has_value());
    EXPECT_EQ(state->clientState, "INACTIVE");
    EXPECT_FALSE(state->ssid.has_value());
    EXPECT_FALSE(parseWpaStatus("ssid=Home\n").has_value());
}

TEST(WirelessTest, ParseWpaScanResults)
{
    auto results = parseWpaScanResults(
        "bssid / frequency / signal level / flags / ssid\n"
        "aa:bb:cc:dd:ee:ff\t5180\t-52\t[WPA2-PSK-CCMP][ESS]\tHome Net\n"
        "aa:bb:cc:dd:ee:00\t2412\t-70\t[RSN-SAE-CCMP][ESS]\tHome3\n"
        "aa:bb:cc:dd:ee:01\t2437\t-80\t[WPA2-PSK-CCMP][RSN-SAE-CCMP]"
        "[ESS]\tTransition\n"
        "aa:bb:cc:dd:ee:02\t2462\t-60\t[ESS]\tCafe\n"
        "aa:bb:cc:dd:ee:03\t2462\t-60\t[WEP][ESS]\tOld\n"
        "aa:bb:cc:dd:ee:04\t5180\t-65\t[WPA2-EAP-CCMP][ESS]\tCorp\n");
    ASSERT_TRUE(results.has_value());
    ASSERT_EQ(results->size(), 6U);
    EXPECT_EQ(results->at(0).security, "WPA2_PERSONAL");
    EXPECT_EQ(results->at(0).signalDb.value_or(0), -52);
    EXPECT_EQ(results->at(0).channel, 36U);
    EXPECT_EQ(results->at(1).security, "WPA3_SAE");
    EXPECT_EQ(results->at(1).operatingFrequency, "FREQ_2GHZ");
    EXPECT_EQ(results->at(2).security, "WPA3_2_SAE_TRANSITION");
    EXPECT_EQ(results->at(3).security, "OPEN");
    EXPECT_EQ(results->at(4).security, ""); // WEP is not mislabeled
    EXPECT_EQ(results->at(5).security, "WPA2_ENTERPRISE");
}

TEST(WirelessTest, SecurityFromRsnIe)
{
    // RSN IE: version, group CCMP, pairwise CCMP, AKM PSK.
    const std::vector<std::uint8_t> rsnPsk = {
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
        0x00, 0x00};
    auto [security, akms] = securityFromIes(true, rsnPsk, {});
    EXPECT_EQ(security, "WPA2_PERSONAL");
    ASSERT_EQ(akms.size(), 1U);
    EXPECT_EQ(akms[0], "PSK");

    // AKM SAE + PSK: transition mode.
    const std::vector<std::uint8_t> rsnTransition = {
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, 0x00, 0x0f, 0xac, 0x08,
        0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00};
    std::tie(security, akms) = securityFromIes(true, rsnTransition, {});
    EXPECT_EQ(security, "WPA3_2_SAE_TRANSITION");
    EXPECT_EQ(akms.size(), 2U);

    std::tie(security, akms) = securityFromIes(false, {}, {});
    EXPECT_EQ(security, "OPEN");
    std::tie(security, akms) = securityFromIes(true, {}, {});
    EXPECT_EQ(security, ""); // privacy, no RSN/WPA: WEP, unmapped
}

TEST(WirelessTest, ParseNet80211ScanResults)
{
    // One record: SSID "Home", RSN-PSK IE, 5 GHz, rssi -52.
    const std::uint8_t rsnIe[] = {48, 20, 0x01, 0x00, 0x00, 0x0f, 0xac,
        0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x02, 0x00, 0x00};
    std::vector<std::uint8_t> buffer(
        sizeof(ieee80211req_scan_result) + 4 + sizeof(rsnIe) + 4, 0);
    ieee80211req_scan_result record{};
    record.isr_ie_off = sizeof(ieee80211req_scan_result);
    record.isr_ie_len = sizeof(rsnIe);
    record.isr_freq = 5180;
    record.isr_flags = IEEE80211_CHAN_5GHZ;
    record.isr_rssi = -52;
    record.isr_noise = -95;
    record.isr_intval = 100;
    record.isr_capinfo = IEEE80211_CAPINFO_ESS | IEEE80211_CAPINFO_PRIVACY;
    const std::uint8_t bssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    std::memcpy(record.isr_bssid, bssid, sizeof(bssid));
    record.isr_ssid_len = 4;
    record.isr_len = static_cast<std::uint16_t>(
        (sizeof(ieee80211req_scan_result) + 4 + sizeof(rsnIe) + 3) & ~3U);
    std::memcpy(buffer.data(), &record, sizeof(record));
    std::memcpy(buffer.data() + record.isr_ie_off, "Home", 4);
    std::memcpy(buffer.data() + record.isr_ie_off + 4, rsnIe, sizeof(rsnIe));

    const auto results
        = parseNet80211ScanResults(buffer.data(), record.isr_len);
    ASSERT_EQ(results.size(), 1U);
    EXPECT_EQ(results[0].bssid, "aa:bb:cc:dd:ee:ff");
    EXPECT_EQ(results[0].ssid.value_or(""), "Home");
    EXPECT_EQ(results[0].frequency, 5180U);
    EXPECT_EQ(results[0].channel, 36U);
    EXPECT_EQ(results[0].operatingFrequency, "FREQ_5GHZ");
    EXPECT_EQ(results[0].signalDb.value_or(0), -52);
    EXPECT_EQ(results[0].noiseDb.value_or(0), -95);
    EXPECT_EQ(results[0].security, "WPA2_PERSONAL");
    EXPECT_TRUE(results[0].privacy);

    // Truncated buffer decodes nothing, does not crash.
    EXPECT_TRUE(parseNet80211ScanResults(buffer.data(), 8).empty());
}

TEST(WirelessTest, ChannelAndBand)
{
    EXPECT_EQ(channelForFrequency(2412), 1U);
    EXPECT_EQ(channelForFrequency(2484), 14U);
    EXPECT_EQ(channelForFrequency(5180), 36U);
    EXPECT_EQ(channelForFrequency(5955), 1U);
    EXPECT_EQ(channelForFrequency(1234), 0U);
    EXPECT_EQ(operatingFrequencyFor(2437), "FREQ_2GHZ");
    EXPECT_EQ(operatingFrequencyFor(5180), "FREQ_5GHZ");
    EXPECT_EQ(operatingFrequencyFor(6100), "FREQ_6GHZ");
    EXPECT_EQ(operatingFrequencyFor(900), "");
}
