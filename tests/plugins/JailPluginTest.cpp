#include "core/SchemaContext.hpp"
#include "core/SchemaMount.hpp"
#include "SchemaMountSupport.hpp"
#include "plugins/JailPlugin.hpp"
#include "plugins/VmPlugin.hpp"
#include "plugins/VnetPlugin.hpp"
#include "plugins/ZfsPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

// Fake sparverius: records verbs, replies OK (status replies get
// a supervisor field). No socket, no supervisor, no jail/bhyve/
// ZFS anywhere -- matching the boundary (sparverius supervises,
// stelleri configures).
struct FakeSparverius {
    bool present = true;
    std::vector<kernel::SparveriusRequest> requests;

    sparverius_plugin::Backend backend()
    {
        sparverius_plugin::Backend backend;
        backend.socketPresent = [this] { return present; };
        backend.request = [this](const kernel::SparveriusRequest& request)
            -> Result<kernel::SparveriusReply> {
            requests.push_back(request);
            kernel::SparveriusReply reply;
            if (request.verb.ends_with("_STATUS")) {
                reply.fields["supervisor"]
                    = request.verb == "ZFS_POOL_STATUS" ? "imported"
                                                        : "running";
                reply.fields["health"] = "online";
            }
            return reply;
        };
        return backend;
    }

    std::vector<std::string> verbs() const
    {
        std::vector<std::string> result;
        for (const auto& request : requests) {
            result.push_back(request.verb);
        }
        return result;
    }

    std::optional<std::string> field(const std::string& verb,
        const std::string& key) const
    {
        for (const auto& request : requests) {
            if (request.verb != verb) {
                continue;
            }
            for (const auto& [name, value] : request.fields) {
                if (name == key) {
                    return value;
                }
            }
        }
        return std::nullopt;
    }
};

std::optional<libyang::DataNode> buildTree(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    test::MountedScope scope(schema);
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        createPathAcrossMount(schema.context(), root, path, value,
            libyang::CreationOptions::Update);
    }
    return root;
}

} // namespace

TEST(JailPluginTest, EnsureSendsFullSpecAndRemoveForgets)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    JailPlugin::Backend backend;
    backend.sparverius = fake.backend();
    backend.findJail = [](const std::string&)
        -> Result<std::optional<kernel::JailInfo>> {
        return std::optional<kernel::JailInfo>{};
    };
    JailPlugin plugin(backend);

    auto candidate = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
            {"/stelleri-jail:jails/jail[name='web']/exec-start",
                "/usr/sbin/sshd"}});
    ASSERT_TRUE(plugin.apply(candidate, std::nullopt).has_value());
    EXPECT_EQ(fake.verbs(), std::vector<std::string>{"JAIL_ENSURE"});
    EXPECT_EQ(fake.field("JAIL_ENSURE", "name"), "web");
    EXPECT_EQ(fake.field("JAIL_ENSURE", "path"), "/srv/jails/web");
    EXPECT_EQ(fake.field("JAIL_ENSURE", "vnet"), "new");
    EXPECT_EQ(fake.field("JAIL_ENSURE", "exec-start.0"), "/usr/sbin/sshd");

    // Unchanged spec: no IPC at all.
    fake.requests.clear();
    ASSERT_TRUE(plugin.apply(candidate, candidate).has_value());
    EXPECT_TRUE(fake.requests.empty());

    // Removal forgets the definition; the root is never deleted.
    ASSERT_TRUE(plugin.apply(std::nullopt, candidate).has_value());
    EXPECT_EQ(fake.verbs(), std::vector<std::string>{"JAIL_REMOVE"});
}

TEST(JailPluginTest, AbsentSparveriusFailsPlainly)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    fake.present = false;
    JailPlugin::Backend backend;
    backend.sparverius = fake.backend();
    JailPlugin plugin(backend);
    auto candidate = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"}});
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("sparverius"),
        std::string::npos);
    EXPECT_TRUE(fake.requests.empty());
}

TEST(JailPluginTest, ValidationRejectsWrongStackAndCycles)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    FakeSparverius fake;
    JailPlugin::Backend backend;
    backend.sparverius = fake.backend();
    JailPlugin plugin(backend);

    auto wrongStack = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
            {"/stelleri-jail:jails/jail[name='web']/ip4-address",
                "192.0.2.2"}});
    EXPECT_FALSE(plugin.apply(wrongStack, std::nullopt).has_value());

    auto cycle = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='a']/path", "/srv/a"},
            {"/stelleri-jail:jails/jail[name='a']/depends", "b"},
            {"/stelleri-jail:jails/jail[name='b']/path", "/srv/b"},
            {"/stelleri-jail:jails/jail[name='b']/depends", "a"}});
    EXPECT_FALSE(plugin.apply(cycle, std::nullopt).has_value());
    EXPECT_TRUE(fake.requests.empty());
}

TEST(VnetMountedTest, MountedTreeTranslatesToInJailOps)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto tree = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
            {"/stelleri-jail:jails/jail[name='web']" "/stelleri-vnet:vnet-root/ietf-interfaces:interfaces" "/interface[name='epair0b']/ietf-ip:ipv4" "/address[ip='10.0.0.2']/prefix-length",
                "24"},
            {"/stelleri-jail:jails/jail[name='web']" "/stelleri-vnet:vnet-root/ietf-routing:routing" "/control-plane-protocols" "/control-plane-protocol[type='ietf-routing:static']" "[name='static1']/static-routes" "/ietf-ipv4-unicast-routing:ipv4" "/route[destination-prefix='0.0.0.0/0']/next-hop" "/ietf-ipv4-unicast-routing:next-hop-address",
                "10.0.0.1"}});
    auto mounted = VnetPlugin::mountedConfig(tree);
    ASSERT_TRUE(mounted.has_value()) << mounted.error().message;
    ASSERT_EQ(mounted->count("web"), 1u);
    const auto& config = mounted->at("web");
    ASSERT_EQ(config.interfaces.size(), 1u);
    EXPECT_EQ(config.interfaces[0].name, "epair0b");
    ASSERT_EQ(config.interfaces[0].addresses.size(), 1u);
    EXPECT_EQ(config.interfaces[0].addresses[0].prefixLength, 24);
    ASSERT_EQ(config.routes.size(), 1u);
    ASSERT_TRUE(config.routes[0].gateway.has_value());
}

TEST(VnetMountedTest, MountedAclRejectedByName)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto tree = buildTree(schema,
        {{"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
            {"/stelleri-jail:jails/jail[name='web']" "/stelleri-vnet:vnet-root" "/ietf-access-control-list:acls/acl[name='in']/type",
                "ietf-access-control-list:ipv4-acl-type"}});
    auto mounted = VnetPlugin::mountedConfig(tree);
    ASSERT_FALSE(mounted.has_value());
    EXPECT_NE(mounted.error().message.find("acls"), std::string::npos);
}
