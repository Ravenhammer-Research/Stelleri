#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/VnetPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <map>
#include <optional>
#include <set>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

// Fake kernel: jails by name, host-visible interfaces, interfaces
// inside each jail by jid, and a call log. No root, no VIMAGE, no
// real jail -- and no jail creation anywhere, matching the plugin
// boundary (sparverius supervises jails).
class VnetPluginTest : public ::testing::Test {
protected:
    VnetPlugin::Backend backend()
    {
        VnetPlugin::Backend backend;
        backend.findJail = [this](const std::string& name)
            -> Result<std::optional<kernel::JailInfo>> {
            auto it = jails.find(name);
            if (it == jails.end()) {
                return std::optional<kernel::JailInfo>{};
            }
            return std::optional<kernel::JailInfo>{ it->second };
        };
        backend.moveInterface = [this](const std::string& interface,
                                    int jid) -> Result<> {
            calls.push_back(std::format("move {} {}", interface, std::to_string(jid)));
            hostInterfaces.erase(interface);
            jailInterfaces[jid].push_back(interface);
            return {};
        };
        backend.reclaimInterface = [this](const std::string& interface,
                                       int jid) -> Result<> {
            calls.push_back(
                std::format("reclaim {} {}", interface, std::to_string(jid)));
            hostInterfaces.insert(interface);
            return {};
        };
        backend.listJailInterfaces = [this](int jid)
            -> Result<std::vector<std::string>> {
            if (listError) {
                return fail("jail_attach failed: Operation not permitted");
            }
            auto it = jailInterfaces.find(jid);
            if (it == jailInterfaces.end()) {
                return std::vector<std::string>{ "lo0" };
            }
            return it->second;
        };
        backend.interfaceExists = [this](const std::string& name) {
            return hostInterfaces.contains(name);
        };
        backend.createEpair = [this](const std::string& name) -> Result<> {
            calls.push_back(std::format("create {}", name));
            hostInterfaces.insert(std::format("{}a", name));
            hostInterfaces.insert(std::format("{}b", name));
            return {};
        };
        backend.destroyInterface = [this](const std::string& name)
            -> Result<> {
            calls.push_back(std::format("destroy {}", name));
            hostInterfaces.erase(name);
            // Destroying one end destroys the pair.
            if (name.ends_with('a') || name.ends_with('b')) {
                std::string peer = name;
                peer.back() = name.back() == 'a' ? 'b' : 'a';
                hostInterfaces.erase(peer);
            }
            return {};
        };
        return backend;
    }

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
            if (!root) {
                return std::nullopt;
            }
        }
        return root;
    }

    static std::string jail(const std::string& name)
    {
        return std::format("/stelleri-vnet:vnet/jail[name='{}']", name);
    }

    static std::string pair(const std::string& name)
    {
        return std::format("/stelleri-vnet:vnet/epair-pair[name='{}']", name);
    }

    void addJail(const std::string& name, int jid, bool vnet = true)
    {
        kernel::JailInfo info;
        info.jid = jid;
        info.name = name;
        info.path = std::format("/jails/{}", name);
        info.hostname = std::format("{}.example", name);
        info.vnet = vnet;
        info.persist = true;
        jails[name] = info;
        jailInterfaces[jid] = { "lo0" };
    }

    SchemaContext schema{ STELLERI_YANG_DIR };
    std::map<std::string, kernel::JailInfo> jails;
    std::set<std::string> hostInterfaces;
    std::map<int, std::vector<std::string>> jailInterfaces;
    std::vector<std::string> calls;
    bool listError = false;
};

} // namespace

TEST_F(VnetPluginTest, DesiredConfigTranslation)
{
    auto tree = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
        { std::format("{}/enabled", jail("db")), "false" },
        { std::format("{}/b-jail", pair("epair0")), "web" },
    });
    ASSERT_TRUE(tree.has_value());
    auto desired = VnetPlugin::desiredConfig(tree);
    ASSERT_EQ(desired.jails.size(), 2u);
    EXPECT_TRUE(desired.jails.at("web").enabled);
    EXPECT_EQ(desired.jails.at("web").interfaces,
        (std::vector<std::string>{ "igb1" }));
    EXPECT_FALSE(desired.jails.at("db").enabled);
    ASSERT_EQ(desired.pairs.size(), 1u);
    EXPECT_FALSE(desired.pairs.at("epair0").aJail.has_value());
    EXPECT_EQ(desired.pairs.at("epair0").bJail.value_or(""), "web");
    EXPECT_TRUE(VnetPlugin::desiredConfig(std::nullopt).empty());
}

TEST_F(VnetPluginTest, AssignInterfaceToExistingVnetJail)
{
    addJail("web", 7);
    hostInterfaces = { "igb1" };
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(calls, (std::vector<std::string>{ "move igb1 7" }));
}

TEST_F(VnetPluginTest, AbsentJailWithAssignmentFailsPlainly)
{
    hostInterfaces = { "igb1" };
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("does not exist"),
        std::string::npos);
    EXPECT_NE(result.error().message.find("sparverius"),
        std::string::npos);
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, NonVnetJailFailsPlainly)
{
    addJail("web", 7, /*vnet=*/false);
    hostInterfaces = { "igb1" };
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("no virtual network stack"),
        std::string::npos);
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, AbsentJailBindingWithoutAssignmentsStored)
{
    // Pre-provisioning: the binding may name a jail sparverius has
    // not created yet, as long as nothing is assigned to it.
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, DisabledBindingReclaims)
{
    addJail("web", 7);
    auto running = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "false" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(running.has_value());
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, running);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(calls, (std::vector<std::string>{ "reclaim igb1 7" }));
}

TEST_F(VnetPluginTest, RemovingAssignmentReclaims)
{
    addJail("web", 7);
    auto running = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
    });
    ASSERT_TRUE(running.has_value());
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, running);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(calls, (std::vector<std::string>{ "reclaim igb1 7" }));
}

TEST_F(VnetPluginTest, RemovingAssignmentFromGoneJailDoesNotTrap)
{
    // The jail was destroyed (its loaned interfaces were released
    // by the kernel); removing the assignment must still commit.
    auto running = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
    });
    ASSERT_TRUE(running.has_value());
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, running);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, MovingAssignmentBetweenJails)
{
    addJail("web", 7);
    addJail("db", 8);
    auto running = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
        { std::format("{}/enabled", jail("db")), "true" },
    });
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/enabled", jail("db")), "true" },
        { std::format("{}/interfaces", jail("db")), "igb1" },
    });
    ASSERT_TRUE(running.has_value());
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, running);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    // Reclaim from the old jail first, then loan to the new one.
    EXPECT_EQ(calls,
        (std::vector<std::string>{ "reclaim igb1 7", "move igb1 8" }));
}

TEST_F(VnetPluginTest, AlreadyLoanedInterfaceIsSkipped)
{
    // Same assignment in running and candidate, interface absent
    // from the host: it is already in the jail, not an error.
    addJail("web", 7);
    auto tree = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(tree.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(tree, tree);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, AbsentInterfaceWithNewAssignmentFails)
{
    addJail("web", 7);
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb9" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("igb9"), std::string::npos);
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, DuplicateAssignmentRejected)
{
    addJail("web", 7);
    addJail("db", 8);
    hostInterfaces = { "igb1" };
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
        { std::format("{}/enabled", jail("db")), "true" },
        { std::format("{}/interfaces", jail("db")), "igb1" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, EpairEndListedUnderJailRejected)
{
    // The pair entry owns its ends; listing one under a jail too
    // would double-assign it.
    addJail("web", 7);
    hostInterfaces = { "epair0a", "epair0b" };
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "epair0b" },
        { std::format("{}/b-jail", pair("epair0")), "web" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, LoopbackRejected)
{
    addJail("web", 7);
    hostInterfaces = { "lo0" };
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "lo0" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("lo0"), std::string::npos);
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, ManagedInterfaceEntryRejected)
{
    addJail("web", 7);
    hostInterfaces = { "igb1" };
    auto candidate = build({
        { "/ietf-interfaces:interfaces/interface[name='igb1']/type",
            "iana-if-type:ethernetCsmacd" },
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("managed"), std::string::npos);
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, UnmanagedEntryWithPeerAccepted)
{
    addJail("web", 7);
    hostInterfaces = { "epair0a", "epair0b" };
    auto candidate = build({
        { "/ietf-interfaces:interfaces/interface[name='epair0a']/type",
            "stelleri-if-type:epair" },
        { "/ietf-interfaces:interfaces/interface[name='epair0a']" "/stelleri-interfaces:managed",
            "false" },
        { "/ietf-interfaces:interfaces/interface[name='epair0a']" "/stelleri-vnet:peer-interface",
            "epair0b" },
        { "/ietf-interfaces:interfaces/interface[name='epair0b']/type",
            "stelleri-if-type:epair" },
        { "/ietf-interfaces:interfaces/interface[name='epair0b']" "/stelleri-interfaces:managed",
            "false" },
        { "/ietf-interfaces:interfaces/interface[name='epair0b']" "/stelleri-vnet:peer-interface",
            "epair0a" },
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/b-jail", pair("epair0")), "web" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(calls, (std::vector<std::string>{ "move epair0b 7" }));
}

TEST_F(VnetPluginTest, AddressConfigForAssignedRejected)
{
    addJail("web", 7);
    hostInterfaces = { "igb1" };
    auto candidate = build({
        { "/ietf-interfaces:interfaces/interface[name='igb1']/type",
            "iana-if-type:ethernetCsmacd" },
        { "/ietf-interfaces:interfaces/interface[name='igb1']" "/stelleri-interfaces:managed",
            "false" },
        { "/ietf-interfaces:interfaces/interface[name='igb1']" "/ietf-ip:ipv4/enabled",
            "true" },
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("ipv4"), std::string::npos);
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, PeerMismatchRejected)
{
    auto candidate = build({
        { "/ietf-interfaces:interfaces/interface[name='epair0a']/type",
            "stelleri-if-type:epair" },
        { "/ietf-interfaces:interfaces/interface[name='epair0a']" "/stelleri-vnet:peer-interface",
            "epair1b" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("peer-interface"),
        std::string::npos);
}

TEST_F(VnetPluginTest, NonReciprocalPeerRejected)
{
    auto candidate = build({
        { "/ietf-interfaces:interfaces/interface[name='igb1']/type",
            "iana-if-type:ethernetCsmacd" },
        { "/ietf-interfaces:interfaces/interface[name='igb1']" "/stelleri-vnet:peer-interface",
            "igb2" },
        { "/ietf-interfaces:interfaces/interface[name='igb2']/type",
            "iana-if-type:ethernetCsmacd" },
        { "/ietf-interfaces:interfaces/interface[name='igb2']" "/stelleri-vnet:peer-interface",
            "igb3" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("peer-interface"),
        std::string::npos);
}

TEST_F(VnetPluginTest, EpairPairCreatedAndBJailLoaned)
{
    addJail("web", 7);
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/b-jail", pair("epair0")), "web" },
    });
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(calls,
        (std::vector<std::string>{ "create epair0", "move epair0b 7" }));
    EXPECT_TRUE(hostInterfaces.contains("epair0a"));
    EXPECT_FALSE(hostInterfaces.contains("epair0b"));
}

TEST_F(VnetPluginTest, EpairPairRemovalReclaimsThenDestroys)
{
    addJail("web", 7);
    hostInterfaces = { "epair0a" }; // b-end loaned, absent from host
    auto running = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/b-jail", pair("epair0")), "web" },
    });
    auto candidate = build({
        { std::format("{}/enabled", jail("web")), "true" },
    });
    ASSERT_TRUE(running.has_value());
    ASSERT_TRUE(candidate.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(candidate, running);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(calls, (std::vector<std::string>{
                         "reclaim epair0b 7", "destroy epair0a" }));
}

TEST_F(VnetPluginTest, ExistingPairNotRecreatedWhenBothEndsAbsent)
{
    // Pair in running and candidate, neither end host-visible:
    // both loaned, or destroyed externally. Do not recreate under
    // a running jail; pair-state reports absent instead.
    addJail("web", 7);
    addJail("db", 8);
    auto tree = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/enabled", jail("db")), "true" },
        { std::format("{}/a-jail", pair("epair0")), "db" },
        { std::format("{}/b-jail", pair("epair0")), "web" },
    });
    ASSERT_TRUE(tree.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.apply(tree, tree);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_TRUE(calls.empty());
}

TEST_F(VnetPluginTest, OperationalState)
{
    addJail("web", 7);
    jailInterfaces[7] = { "lo0", "igb1", "epair0b" };
    hostInterfaces = { "epair0a" };
    auto root = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
        { std::format("{}/enabled", jail("ghost")), "true" },
        { std::format("{}/b-jail", pair("epair0")), "web" },
    });
    ASSERT_TRUE(root.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(result.has_value()) << result.error().message;

    auto state = yang::subtree(root, std::format("{}/jail-state", jail("web")));
    ASSERT_TRUE(state.has_value());
    EXPECT_EQ(yang::value(*state, "jid", "stelleri-vnet"),
        std::optional<std::string>("7"));
    EXPECT_EQ(yang::value(*state, "vnet", "stelleri-vnet"),
        std::optional<std::string>("true"));
    EXPECT_EQ(yang::value(*state, "path", "stelleri-vnet"),
        std::optional<std::string>("/jails/web"));
    EXPECT_EQ(yang::values(*state, "interfaces-present", "stelleri-vnet"),
        (std::vector<std::string>{ "lo0", "igb1", "epair0b" }));
    auto assigned = yang::subtree(root,
        std::format("{}/jail-state/assigned-interface[name='igb1']", jail("web")));
    ASSERT_TRUE(assigned.has_value());
    EXPECT_EQ(yang::value(*assigned, "location", "stelleri-vnet"),
        std::optional<std::string>("jail"));

    // Absent jail: no jail-state at all; absence is the report.
    EXPECT_FALSE(
        yang::subtree(root, std::format("{}/jail-state", jail("ghost"))).has_value());

    auto pairState = yang::subtree(root, std::format("{}/pair-state", pair("epair0")));
    ASSERT_TRUE(pairState.has_value());
    EXPECT_EQ(yang::value(*pairState, "a-interface", "stelleri-vnet"),
        std::optional<std::string>("epair0a"));
    EXPECT_EQ(yang::value(*pairState, "a-peer", "stelleri-vnet"),
        std::optional<std::string>("epair0b"));
    EXPECT_EQ(yang::value(*pairState, "b-peer", "stelleri-vnet"),
        std::optional<std::string>("epair0a"));
    EXPECT_EQ(yang::value(*pairState, "a-location", "stelleri-vnet"),
        std::optional<std::string>("host"));
    EXPECT_EQ(yang::value(*pairState, "b-location", "stelleri-vnet"),
        std::optional<std::string>("jail"));
}

TEST_F(VnetPluginTest, OperationalPresentErrorDoesNotFailRead)
{
    addJail("web", 7);
    listError = true;
    auto root = build({
        { std::format("{}/enabled", jail("web")), "true" },
        { std::format("{}/interfaces", jail("web")), "igb1" },
    });
    ASSERT_TRUE(root.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(result.has_value()) << result.error().message;
    auto state = yang::subtree(root, std::format("{}/jail-state", jail("web")));
    ASSERT_TRUE(state.has_value());
    EXPECT_TRUE(
        yang::value(*state, "present-error", "stelleri-vnet").has_value());
    // Assigned and absent from the host while the jail exists:
    // location is inferred as jail even without the in-jail list.
    auto assigned = yang::subtree(root,
        std::format("{}/jail-state/assigned-interface[name='igb1']", jail("web")));
    ASSERT_TRUE(assigned.has_value());
    EXPECT_EQ(yang::value(*assigned, "location", "stelleri-vnet"),
        std::optional<std::string>("jail"));
}

TEST_F(VnetPluginTest, OperationalNonVnetJail)
{
    addJail("web", 7, /*vnet=*/false);
    auto root = build({
        { std::format("{}/enabled", jail("web")), "true" },
    });
    ASSERT_TRUE(root.has_value());
    VnetPlugin plugin(backend());
    auto result = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(result.has_value()) << result.error().message;
    auto state = yang::subtree(root, std::format("{}/jail-state", jail("web")));
    ASSERT_TRUE(state.has_value());
    EXPECT_EQ(yang::value(*state, "vnet", "stelleri-vnet"),
        std::optional<std::string>("false"));
    EXPECT_TRUE(
        yang::value(*state, "present-error", "stelleri-vnet").has_value());
}

TEST_F(VnetPluginTest, OperationalUnconfiguredJailsNotClaimed)
{
    // A jail exists in the kernel but has no binding: operational
    // state must not invent a binding for it.
    addJail("foreign", 9);
    std::optional<libyang::DataNode> root;
    VnetPlugin plugin(backend());
    auto result = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_FALSE(root.has_value());
}
