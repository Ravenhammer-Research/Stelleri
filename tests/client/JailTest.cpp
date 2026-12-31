#include "client/Netconf.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

bool hasLeaf(const std::vector<client::LeafEdit>& leaves,
    const std::string& path, const std::optional<std::string>& value,
    const std::string& operation = "merge")
{
    for (const auto& leaf : leaves) {
        if (leaf.path == path && leaf.value == value
            && leaf.operation == operation) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(JailClient, JailEditExpandsToLeafEdits)
{
    client::JailEdit edit;
    edit.name = "web";
    edit.fields = {{"path", "/srv/jails/web"}, {"vnet", "new"},
        {"mount[destination='/dev']/source", "/dev"}};
    edit.lists = {{"exec-start", {"/usr/sbin/sshd", "-D"}}};
    auto leaves = client::jailLeafEdits({edit});
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']" "/mount[destination='/dev']/source",
        "/dev"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']/exec-start",
        "/usr/sbin/sshd"));
    EXPECT_TRUE(hasLeaf(*leaves,
        "/stelleri-jail:jails/jail[name='web']/exec-start", "-D"));
}

TEST(JailClient, UnknownFieldRejected)
{
    client::JailEdit edit;
    edit.name = "web";
    edit.fields = {{"shell-command", "rm -rf /"}};
    EXPECT_FALSE(client::jailLeafEdits({edit}).has_value());

    client::VmEdit vm;
    vm.name = "web";
    vm.fields = {{"disk[name='root']/shell", "x"}};
    EXPECT_FALSE(client::vmLeafEdits({vm}).has_value());

    client::ZfsPoolEdit pool;
    pool.name = "tank";
    pool.fields = {{"dataset[name='tank/x']/encryption-key", "secret"}};
    EXPECT_FALSE(client::zfsLeafEdits({pool}).has_value());
}

TEST(JailClient, ParseOperationalTree)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    std::optional<libyang::DataNode> root;
    const std::vector<std::pair<std::string, std::string>> leaves = {
        {"/stelleri-jail:jails/jail[name='web']/path", "/srv/jails/web"},
        {"/stelleri-jail:jails/jail[name='web']/vnet", "new"},
        {"/stelleri-jail:jails/jail[name='web']/state/supervisor",
            "running"},
        {"/stelleri-jail:jails/jail[name='web']/state/jid", "7"},
    };
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
        } else {
            root->newPath(path, value, libyang::CreationOptions::Update);
        }
    }
    ASSERT_TRUE(root.has_value());

    auto jails = client::parseJails(*root);
    ASSERT_EQ(jails.size(), 1u);
    EXPECT_EQ(jails[0].name, "web");
    EXPECT_EQ(jails[0].supervisor, "running");
    EXPECT_EQ(jails[0].jid, 7);
}
