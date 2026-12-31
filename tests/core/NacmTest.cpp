#include "core/Nacm.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

class NacmTest : public ::testing::Test {
protected:
    NacmTest()
        : schema(STELLERI_YANG_DIR)
    {
    }

    /// Build a data forest from path/value leaves. No XML strings.
    std::optional<libyang::DataNode> build(
        const std::vector<std::pair<std::string, std::string>>& leaves)
    {
        std::optional<libyang::DataNode> root;
        for (const auto& [path, value] : leaves) {
            if (!root) {
                root = schema.context().newPath(path, value);
            } else {
                root->newPath(path, value, libyang::CreationOptions::Update);
            }
        }
        if (root) {
            root = root->firstSibling();
            libyang::validateAll(root, libyang::ValidationOptions::NoState);
        }
        return root;
    }

    /// NACM tree from leaves below /ietf-netconf-acm:nacm.
    std::optional<libyang::DataNode> nacmTree(
        const std::vector<std::pair<std::string, std::string>>& leaves)
    {
        std::vector<std::pair<std::string, std::string>> full;
        full.reserve(leaves.size());
        for (const auto& [path, value] : leaves) {
            full.emplace_back(std::format("/ietf-netconf-acm:nacm/{}", path), value);
        }
        auto root = build(full);
        if (!root) {
            return std::nullopt;
        }
        return root->findPath("/ietf-netconf-acm:nacm");
    }

    /// One rule-list with a single rule. Extra rule leaves are
    /// (leaf, value) pairs below the rule.
    std::optional<libyang::DataNode> ruleList(const std::string& listName,
        const std::string& group, const std::string& ruleName,
        const std::vector<std::pair<std::string, std::string>>& ruleLeaves,
        const std::vector<std::pair<std::string, std::string>>& nacmLeaves = {})
    {
        std::vector<std::pair<std::string, std::string>> leaves = nacmLeaves;
        const std::string list = std::format("rule-list[name='{}']", listName);
        leaves.emplace_back(std::format("{}/group", list), group);
        for (const auto& [leaf, value] : ruleLeaves) {
            leaves.emplace_back(std::format("{}/rule[name='{}']/{}", list, ruleName, leaf), value);
        }
        return nacmTree(leaves);
    }

    std::optional<libyang::DataNode> interfacesTree()
    {
        auto root = build({
            {"/ietf-interfaces:interfaces/interface[name='em0']/type",
                "iana-if-type:ethernetCsmacd"},
            {"/ietf-interfaces:interfaces/interface[name='em1']/type",
                "iana-if-type:ethernetCsmacd"},
        });
        if (!root) {
            return std::nullopt;
        }
        auto node = root->findPath("/ietf-interfaces:interfaces");
        return node ? std::optional(node->duplicate(libyang::DuplicationOptions::Recursive)) : std::nullopt;
    }

    /// Central keystore with one cleartext private key. The
    /// cleartext-private-key leaf carries nacm:default-deny-all and
    /// the keystore/asymmetric-keys containers nacm:default-deny-write
    /// (ietf-keystore / ietf-crypto-types).
    std::optional<libyang::DataNode> keystoreTree()
    {
        const std::string asym = "/ietf-keystore:keystore/asymmetric-keys" "/asymmetric-key[name='dtls-key']";
        auto root = build({
            {std::format("{}/name", asym), "dtls-key"},
            {std::format("{}/public-key-format", asym),
                "ietf-crypto-types:subject-public-key-info-format"},
            {std::format("{}/public-key", asym), "MAMCAQA="},
            {std::format("{}/private-key-format", asym),
                "ietf-crypto-types:one-asymmetric-key-format"},
            {std::format("{}/cleartext-private-key", asym), "MAMCAQA="},
        });
        if (!root) {
            return std::nullopt;
        }
        auto node = root->findPath("/ietf-keystore:keystore");
        return node ? std::optional(node->duplicate(libyang::DuplicationOptions::Recursive)) : std::nullopt;
    }

    /// Central truststore with one certificate; cert-data carries
    /// nacm:default-deny-all (ietf-crypto-types).
    std::optional<libyang::DataNode> truststoreTree()
    {
        const std::string bag = "/ietf-truststore:truststore/certificate-bags" "/certificate-bag[name='clients']";
        auto root = build({
            {std::format("{}/name", bag), "clients"},
            {std::format("{}/certificate[name='ca']/name", bag), "ca"},
            {std::format("{}/certificate[name='ca']/cert-data", bag), "MAUwAwIBAQ=="},
        });
        if (!root) {
            return std::nullopt;
        }
        auto node = root->findPath("/ietf-truststore:truststore");
        return node ? std::optional(node->duplicate(libyang::DuplicationOptions::Recursive)) : std::nullopt;
    }

    static std::string printed(const std::optional<libyang::DataNode>& data)
    {
        if (!data) {
            return {};
        }
        return data->printStr(libyang::DataFormat::JSON,
                   libyang::PrintFlags::Siblings)
            .value_or("");
    }

    SchemaContext schema;
};

TEST_F(NacmTest, NoConfigurationUsesDefaults)
{
    NacmSubject alice{"alice", {}};
    auto allowed = Nacm::checkExec(std::nullopt, alice, "ietf-netconf", "get");
    ASSERT_TRUE(allowed.has_value());
    EXPECT_TRUE(*allowed);
}

TEST_F(NacmTest, RuleListGroupDeniesOneRpc)
{
    auto nacm = ruleList("r1", "admins", "no-get",
        {{"module-name", "ietf-netconf"}, {"rpc-name", "get"}, {"action", "deny"}},
        {{"groups/group[name='admins']/user-name", "alice"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get"));
    // exec-default is permit.
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get-config"));
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "edit-config"));
}

TEST_F(NacmTest, ExecDefaultDenyWithExplicitPermit)
{
    auto nacm = ruleList("r1", "*", "allow-get",
        {{"module-name", "ietf-netconf"}, {"rpc-name", "get"}, {"action", "permit"}},
        {{"exec-default", "deny"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject bob{"bob", {}};
    EXPECT_TRUE(*Nacm::checkExec(nacm, bob, "ietf-netconf", "get"));
    EXPECT_FALSE(*Nacm::checkExec(nacm, bob, "ietf-netconf", "get-config"));
}

TEST_F(NacmTest, ExternalGroupsOnlyWhenEnabled)
{
    auto nacm = ruleList("r1", "ops", "deny-all",
        {{"module-name", "*"}, {"rpc-name", "*"}, {"action", "deny"}},
        {{"enable-external-groups", "true"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject carol{"carol", {"ops"}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, carol, "ietf-netconf", "get"));

    NacmSubject dave{"dave", {"ops"}};
    auto disabled = ruleList("r1", "ops", "deny-all",
        {{"module-name", "*"}, {"rpc-name", "*"}, {"action", "deny"}},
        {{"enable-external-groups", "false"}});
    ASSERT_TRUE(disabled.has_value());
    EXPECT_TRUE(*Nacm::checkExec(disabled, dave, "ietf-netconf", "get"));
}

TEST_F(NacmTest, DisabledNacmPermitsEverything)
{
    auto nacm = nacmTree({{"enable-nacm", "false"}, {"exec-default", "deny"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get"));
}

TEST_F(NacmTest, AccessOperationsMustMatchExec)
{
    auto nacm = ruleList("r1", "*", "read-only-deny",
        {{"module-name", "*"}, {"rpc-name", "*"},
            {"access-operations", "read"}, {"action", "deny"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    // The rule is for read access, so exec is still permitted by default.
    EXPECT_TRUE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "get"));
}

TEST_F(NacmTest, DefaultsOnlyAreNotConfigured)
{
    std::optional<libyang::DataNode> nacm
        = schema.context().newPath("/ietf-netconf-acm:nacm").firstSibling();
    libyang::validateAll(nacm, libyang::ValidationOptions::NoState);
    ASSERT_TRUE(nacm.has_value());
    EXPECT_FALSE(Nacm::isConfigured(*nacm));
}

TEST_F(NacmTest, ReadRuleFiltersDataTree)
{
    auto nacm = ruleList("r1", "*", "deny-em0",
        {{"module-name", "ietf-interfaces"},
            {"path", "/ietf-interfaces:interfaces/interface[name='em0']"},
            {"access-operations", "read"}, {"action", "deny"}});
    ASSERT_TRUE(nacm.has_value());
    ASSERT_TRUE(Nacm::isConfigured(*nacm));

    auto interfaces = interfacesTree();
    ASSERT_TRUE(interfaces.has_value());

    NacmEvaluator evaluator(*nacm, NacmSubject{"alice", {}}, interfaces);
    auto em0 = interfaces->findPath("interface[name='em0']");
    auto em1 = interfaces->findPath("interface[name='em1']");
    ASSERT_TRUE(em0.has_value());
    ASSERT_TRUE(em1.has_value());
    EXPECT_FALSE(evaluator.check(NacmOperation::Read, *em0));
    EXPECT_TRUE(evaluator.check(NacmOperation::Read, *em1));

    auto filtered = Nacm::filterReadable(interfaces, *nacm, NacmSubject{"alice", {}});
    ASSERT_TRUE(filtered.has_value());
    const auto json = filtered->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings).value_or("");
    EXPECT_EQ(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("em1"), std::string::npos);
}

TEST_F(NacmTest, WriteRuleDeniesEdit)
{
    auto nacm = ruleList("r1", "*", "deny-em0-write",
        {{"module-name", "ietf-interfaces"},
            {"path", "/ietf-interfaces:interfaces/interface[name='em0']"},
            {"access-operations", "update"}, {"action", "deny"}},
        {{"write-default", "permit"}});
    ASSERT_TRUE(nacm.has_value());

    auto interfaces = interfacesTree();
    ASSERT_TRUE(interfaces.has_value());

    auto denied = Nacm::checkWritable(*interfaces, *nacm, NacmSubject{"alice", {}});
    EXPECT_FALSE(denied.has_value());

    // Without em0 the same rules permit the write.
    auto em1 = interfaces->findPath("interface[name='em1']");
    ASSERT_TRUE(em1.has_value());
    auto allowed = Nacm::checkWritable(*em1, *nacm, NacmSubject{"alice", {}});
    EXPECT_TRUE(allowed.has_value()) << allowed.error().message;
}

TEST_F(NacmTest, WriteDefaultDenyAppliesWhenConfigured)
{
    auto nacm = ruleList("unrelated", "*", "allow-netconf",
        {{"module-name", "ietf-netconf"}, {"rpc-name", "get"}, {"action", "permit"}});
    ASSERT_TRUE(nacm.has_value());

    auto interfaces = interfacesTree();
    ASSERT_TRUE(interfaces.has_value());

    auto denied = Nacm::checkWritable(*interfaces, *nacm, NacmSubject{"alice", {}});
    EXPECT_FALSE(denied.has_value());
}

TEST_F(NacmTest, NotificationRule)
{
    std::optional<libyang::DataNode> notification
        = schema.context()
              .newPath("/ietf-netconf-notifications:netconf-config-change/datastore",
                  "running")
              .firstSibling();
    ASSERT_TRUE(notification.has_value());

    auto nacm = ruleList("r1", "*", "deny-config-change",
        {{"module-name", "ietf-netconf-notifications"},
            {"notification-name", "netconf-config-change"},
            {"access-operations", "exec"}, {"action", "deny"}});
    ASSERT_TRUE(nacm.has_value());

    NacmEvaluator denied(*nacm, NacmSubject{"alice", {}}, notification);
    EXPECT_FALSE(denied.checkNotification(*notification));

    auto permittedNacm = ruleList("r1", "*", "allow-config-change",
        {{"module-name", "ietf-netconf-notifications"},
            {"notification-name", "netconf-config-change"},
            {"access-operations", "exec"}, {"action", "permit"}});
    ASSERT_TRUE(permittedNacm.has_value());
    NacmEvaluator permitted(*permittedNacm, NacmSubject{"alice", {}}, notification);
    EXPECT_TRUE(permitted.checkNotification(*notification));
}

TEST_F(NacmTest, NodeBuiltNacm)
{
    auto nacm = ruleList("deny-read-interfaces", "*", "deny-read",
        {{"module-name", "ietf-interfaces"},
            {"path", "/ietf-interfaces:interfaces"},
            {"access-operations", "read"}, {"action", "deny"}},
        {{"enable-nacm", "true"}, {"read-default", "permit"},
            {"write-default", "deny"}, {"exec-default", "permit"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject alice{"alice", {}};
    auto allowed = Nacm::checkExec(nacm, alice, "ietf-netconf", "get");
    ASSERT_TRUE(allowed.has_value());
    EXPECT_TRUE(*allowed);
}

TEST_F(NacmTest, WheelGroupPermitsWriteByDefault)
{
    auto nacm = ruleList("unrelated", "ops", "allow-netconf",
        {{"module-name", "ietf-netconf"}, {"rpc-name", "get"}, {"action", "permit"}});
    ASSERT_TRUE(nacm.has_value());

    auto interfaces = interfacesTree();
    ASSERT_TRUE(interfaces.has_value());

    // write-default is deny, but the administrator group is covered by the
    // built-in default rule-list.
    NacmSubject root{"root", {"wheel"}};
    auto allowed = Nacm::checkWritable(*interfaces, *nacm, root);
    EXPECT_TRUE(allowed.has_value()) << allowed.error().message;

    NacmSubject alice{"alice", {}};
    EXPECT_FALSE(Nacm::checkWritable(*interfaces, *nacm, alice).has_value());
}

TEST_F(NacmTest, WheelGroupPermitsExecDespiteDefaultDeny)
{
    auto nacm = nacmTree({{"exec-default", "deny"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject root{"root", {"wheel"}};
    EXPECT_TRUE(*Nacm::checkExec(nacm, root, "ietf-netconf", "edit-config"));

    NacmSubject alice{"alice", {}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, alice, "ietf-netconf", "edit-config"));
}

TEST_F(NacmTest, ExplicitDenyBeatsWheelDefault)
{
    auto nacm = ruleList("admins", "wheel", "no-edit",
        {{"module-name", "ietf-netconf"}, {"rpc-name", "edit-config"}, {"action", "deny"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject root{"root", {"wheel"}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, root, "ietf-netconf", "edit-config"));
}

TEST_F(NacmTest, WheelDefaultRequiresExternalGroups)
{
    auto nacm = nacmTree({{"enable-external-groups", "false"}, {"exec-default", "deny"}});
    ASSERT_TRUE(nacm.has_value());

    NacmSubject root{"root", {"wheel"}};
    EXPECT_FALSE(*Nacm::checkExec(nacm, root, "ietf-netconf", "edit-config"));
}

TEST_F(NacmTest, DefaultDenyAllSecretLeafNotReadableByPermittedReader)
{
    // NACM configured with the most permissive defaults: read and
    // write both default to permit, and no rule mentions the
    // keystore. The secret leaf must still not be readable, for a
    // plain reader or for wheel: nacm:default-deny-all overrides
    // read-default and the built-in wheel rule-list.
    auto nacm = nacmTree({{"read-default", "permit"}, {"write-default", "permit"}});
    ASSERT_TRUE(nacm.has_value());
    ASSERT_TRUE(Nacm::isConfigured(*nacm));

    auto keystore = keystoreTree();
    ASSERT_TRUE(keystore.has_value());
    for (const NacmSubject& subject :
        {NacmSubject{"alice", {}}, NacmSubject{"root", {"wheel"}}}) {
        auto filtered = Nacm::filterReadable(keystore, *nacm, subject);
        const auto json = printed(filtered);
        EXPECT_EQ(json.find("cleartext-private-key"), std::string::npos)
            << "secret leaf leaked to " << subject.user << ": " << json;
        // default-deny-write on the containers does not block read:
        // the key's name stays visible.
        EXPECT_NE(json.find("dtls-key"), std::string::npos) << json;
        // Writing the keystore needs an explicit permit rule too,
        // write-default permit and wheel notwithstanding.
        EXPECT_FALSE(Nacm::checkWritable(*keystore, *nacm, subject).has_value())
            << "keystore write permitted for " << subject.user;
    }

    auto truststore = truststoreTree();
    ASSERT_TRUE(truststore.has_value());
    auto filtered = Nacm::filterReadable(truststore, *nacm, NacmSubject{"alice", {}});
    const auto json = printed(filtered);
    EXPECT_EQ(json.find("cert-data"), std::string::npos) << json;
    EXPECT_NE(json.find("clients"), std::string::npos) << json;
    EXPECT_FALSE(
        Nacm::checkWritable(*truststore, *nacm, NacmSubject{"alice", {}}).has_value());
}

TEST_F(NacmTest, DefaultDenyExplicitPermitRuleAllowsSecret)
{
    auto nacm = ruleList("r1", "*", "allow-keystore",
        {{"module-name", "ietf-keystore"},
            {"path", "/ietf-keystore:keystore"},
            {"access-operations", "read update"},
            {"action", "permit"}},
        {{"read-default", "permit"}, {"write-default", "permit"}});
    ASSERT_TRUE(nacm.has_value());

    auto keystore = keystoreTree();
    ASSERT_TRUE(keystore.has_value());
    auto filtered = Nacm::filterReadable(keystore, *nacm, NacmSubject{"alice", {}});
    EXPECT_NE(printed(filtered).find("cleartext-private-key"), std::string::npos);
    auto allowed = Nacm::checkWritable(*keystore, *nacm, NacmSubject{"alice", {}});
    EXPECT_TRUE(allowed.has_value()) << allowed.error().message;
}

TEST_F(NacmTest, DefaultDenyPermitForOtherOperationDoesNotAllow)
{
    // A permit rule for exec only is not a read or write permit: the
    // annotation still denies both.
    auto nacm = ruleList("r1", "*", "exec-keystore",
        {{"module-name", "ietf-keystore"},
            {"path", "/ietf-keystore:keystore"},
            {"access-operations", "exec"},
            {"action", "permit"}},
        {{"read-default", "permit"}, {"write-default", "permit"}});
    ASSERT_TRUE(nacm.has_value());

    auto keystore = keystoreTree();
    ASSERT_TRUE(keystore.has_value());
    auto filtered = Nacm::filterReadable(keystore, *nacm, NacmSubject{"alice", {}});
    EXPECT_EQ(printed(filtered).find("cleartext-private-key"), std::string::npos);
    EXPECT_FALSE(
        Nacm::checkWritable(*keystore, *nacm, NacmSubject{"alice", {}}).has_value());
}

TEST_F(NacmTest, DefaultDenyIgnoredWhenNacmDisabledOrUnconfigured)
{
    auto keystore = keystoreTree();
    ASSERT_TRUE(keystore.has_value());

    // enable-nacm false: RFC 8341 says the extensions are ignored.
    auto disabled = nacmTree({{"enable-nacm", "false"}});
    ASSERT_TRUE(disabled.has_value());
    auto filtered = Nacm::filterReadable(keystore, *disabled, NacmSubject{"alice", {}});
    EXPECT_NE(printed(filtered).find("cleartext-private-key"), std::string::npos);
    EXPECT_TRUE(
        Nacm::checkWritable(*keystore, *disabled, NacmSubject{"alice", {}}).has_value());

    // No NACM configuration at all (defaults only): house policy is
    // no enforcement, so key material can be provisioned before NACM
    // is configured. The transport is the only gate until then.
    std::optional<libyang::DataNode> defaults
        = schema.context().newPath("/ietf-netconf-acm:nacm").firstSibling();
    libyang::validateAll(defaults, libyang::ValidationOptions::NoState);
    ASSERT_TRUE(defaults.has_value());
    ASSERT_FALSE(Nacm::isConfigured(*defaults));
    auto unfiltered = Nacm::filterReadable(keystore, *defaults, NacmSubject{"alice", {}});
    EXPECT_NE(printed(unfiltered).find("cleartext-private-key"), std::string::npos);
    EXPECT_TRUE(
        Nacm::checkWritable(*keystore, *defaults, NacmSubject{"alice", {}}).has_value());
}

TEST_F(NacmTest, NacmTreeItselfIsDefaultDenyAll)
{
    // /ietf-netconf-acm:nacm carries nacm:default-deny-all: once NACM
    // is configured, reading or writing the policy itself needs an
    // explicit permit rule (include one in the first NACM commit).
    auto nacm = nacmTree({{"read-default", "permit"}, {"write-default", "permit"}});
    ASSERT_TRUE(nacm.has_value());
    ASSERT_TRUE(Nacm::isConfigured(*nacm));

    std::optional<libyang::DataNode> forest = nacm;
    auto filtered = Nacm::filterReadable(forest, *nacm, NacmSubject{"root", {"wheel"}});
    EXPECT_EQ(printed(filtered).find("read-default"), std::string::npos);
    EXPECT_FALSE(
        Nacm::checkWritable(*forest, *nacm, NacmSubject{"root", {"wheel"}}).has_value());
}

} // namespace
