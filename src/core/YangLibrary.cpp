#include "core/YangLibrary.hpp"

#include <libyang/libyang.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <format>
#include <functional>
#include <set>
#include <string>
#include <vector>

namespace stelleri {

namespace {

// C API use with no libyang-cpp equivalent: yang-library data generation
// (ly_ctx_get_yanglib_data) and module file locations (lys_module).

/// FNV-1a 64-bit over the module-set identity. The content-id must be a
/// pure function of the module set (names, revisions, namespaces,
/// supported features): the same schema mounted at every
/// mount point and regenerated after a restart must carry the identical
/// content-id (RFC 8525 section 5, RFC 8528 shared-schema), or libyang
/// treats the instances as different schemas. ly_ctx_get_change_count()
/// is a per-context mutation counter and satisfies neither property.
struct ContentIdHash {
    std::uint64_t state = 14695981039346656037ull; // FNV offset basis

    void add(const std::string& text)
    {
        for (const unsigned char byte : text) {
            state ^= byte;
            state *= 1099511628211ull; // FNV prime
        }
        // Field separator so ("ab", "c") and ("a", "bc") differ.
        state ^= 0xff;
        state *= 1099511628211ull;
    }

    std::string hex() const
    {
        static constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(16);
        for (int shift = 60; shift >= 0; shift -= 4) {
            result.push_back(digits[(state >> shift) & 0xf]);
        }
        return result;
    }
};

std::optional<std::string> childValue(const libyang::DataNode& parent, const char* name)
{
    for (auto child : parent.immediateChildren()) {
        if (child.schema().name() == name && child.isTerm()) {
            return child.asTerm().valueStr();
        }
    }
    return std::nullopt;
}

/// Give every module/import-only-module entry its real location: the
/// file libyang loaded it from. The mounted-schema context is built
/// from these locations, so a placeholder (or a duplicate copy found
/// through another search directory) would mount a different file
/// than the parent context loaded. Modules compiled into libyang
/// have no file; only those keep the file://@internal marker.
bool setRealLocations(ly_ctx* ctx, lyd_node* data)
{
    ly_set* set = nullptr;
    if (lyd_find_xpath(data,
            "/ietf-yang-library:yang-library/module-set/module | "
            "/ietf-yang-library:yang-library/module-set/import-only-module",
            &set)
        != LY_SUCCESS) {
        return false;
    }
    bool ok = true;
    for (uint32_t i = 0; ok && i < set->count; ++i) {
        // wrapRawNode() takes ownership: wrapping a node that is
        // part of the yang-library tree would free it when the
        // wrapper dies, corrupting the tree and this set. Read
        // through an unmanaged wrapper, mutate through the C API.
        const auto entry = libyang::wrapUnmanagedRawNode(set->dnodes[i]);
        const auto name = childValue(entry, "name");
        const auto revision = childValue(entry, "revision");
        if (!name) {
            ok = false;
            break;
        }
        const lys_module* module = ly_ctx_get_module(ctx, name->c_str(),
            revision && !revision->empty() ? revision->c_str() : nullptr);
        const std::string location = module && module->filepath
            ? std::string("file://") + module->filepath
            : "file://@internal";
        // Replace whatever location list generation produced with the
        // single real location.
        std::vector<lyd_node*> stale;
        for (lyd_node* child = lyd_child(set->dnodes[i]); child;
             child = child->next) {
            if (std::strcmp(LYD_NAME(child), "location") == 0) {
                stale.push_back(child);
            }
        }
        for (lyd_node* child : stale) {
            lyd_unlink_tree(child);
            lyd_free_tree(child);
        }
        ok = lyd_new_term(set->dnodes[i], nullptr, "location",
                 location.c_str(), 0, nullptr)
            == LY_SUCCESS;
    }
    ly_set_free(set, nullptr);
    return ok;
}

/// Hash the module-set identity out of the generated tree itself, so
/// the content-id covers exactly what a consumer of the yang-library
/// sees: every implemented and import-only module's name, revision,
/// namespace and supported features, in sorted order. Locations are
/// deliberately excluded: moving the yang directory does not change
/// the schema.
std::optional<std::string> moduleSetContentId(const libyang::DataNode& yangLibrary)
{
    std::vector<std::string> entries;
    try {
        // Relative to the yang-library node: below a schema-mount
        // point the tree root is the parent data (network-instances,
        // jails), so an absolute path would match nothing and every
        // mounted yang-library would fail validation.
        for (auto node : yangLibrary.findXPath(
                 "ietf-yang-library:module-set/ietf-yang-library:module | "
                 "ietf-yang-library:module-set/ietf-yang-library:import-only-module")) {
            std::string entry = node.schema().name();
            for (const char* leaf : {"name", "revision", "namespace"}) {
                entry += '\n';
                entry += childValue(node, leaf).value_or("");
            }
            std::vector<std::string> features;
            for (auto child : node.immediateChildren()) {
                if (child.isTerm() && child.schema().name() == "feature") {
                    features.push_back(child.asTerm().valueStr());
                }
            }
            std::sort(features.begin(), features.end());
            for (const auto& feature : features) {
                entry += "\nfeature ";
                entry += feature;
            }
            entries.push_back(std::move(entry));
        }
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (entries.empty()) {
        return std::nullopt;
    }
    std::sort(entries.begin(), entries.end());
    ContentIdHash hash;
    for (const auto& entry : entries) {
        hash.add(entry);
    }
    return hash.hex();
}

} // namespace

std::optional<libyang::DataNode> generateYangLibrary(libyang::Context& context)
{
    ly_ctx* ctx = retrieveContext(context);
    lyd_node* data = nullptr;
    // Placeholder content-id, replaced below with the module-set hash
    // once locations are real.
    if (ly_ctx_get_yanglib_data(ctx, &data, "%s", "0") != LY_SUCCESS) {
        return std::nullopt;
    }

    // sysrepo appends the supported datastores; stelleri supports the same four.
    for (const char* datastore : {"ietf-datastores:running", "ietf-datastores:candidate",
             "ietf-datastores:startup", "ietf-datastores:operational"}) {
        const std::string path = std::format("datastore[name='{}']/schema", datastore);
        const char* value = "complete";
        if (lyd_new_path2(data, nullptr, path.c_str(), value, std::strlen(value) * 8,
                0, 0, nullptr, nullptr)
            != LY_SUCCESS) {
            lyd_free_all(data);
            return std::nullopt;
        }
    }

    if (!setRealLocations(ctx, data)) {
        lyd_free_all(data);
        return std::nullopt;
    }

    // Mounted-only deviations (yang/stelleri-mounted-deviations):
    // listed in the module-set so libyang loads them when building
    // a mounted context, never loaded in the parent context. The
    // location is the bundled yang directory, derived from a
    // stelleri module the parent context did load from there.
    {
        const lys_module* fib = ly_ctx_get_module_latest(ctx, "stelleri-fib");
        std::string location = "file://@internal";
        if (fib && fib->filepath) {
            const std::string fibPath = fib->filepath;
            const auto slash = fibPath.rfind('/');
            if (slash != std::string::npos) {
                location = "file://" + fibPath.substr(0, slash)
                    + "/stelleri-mounted-deviations@2026-12-31.yang";
            }
        }
        const std::string entry =
            "module-set[name='complete']"
            "/module[name='stelleri-mounted-deviations']";
        const struct {
            const char* leaf;
            std::string value;
        } leaves[] = {
            {"revision", "2026-12-31"},
            {"namespace",
                "urn:stelleri:params:xml:ns:yang:stelleri-mounted-deviations"},
            {"location", location},
        };
        for (const auto& [leaf, value] : leaves) {
            const std::string path = entry + "/" + leaf;
            if (lyd_new_path2(data, nullptr, path.c_str(), value.c_str(),
                    value.size() * 8, 0, 0, nullptr, nullptr)
                != LY_SUCCESS) {
                lyd_free_all(data);
                return std::nullopt;
            }
        }
    }

    auto yangLibrary = libyang::wrapRawNode(data);
    const auto contentId = moduleSetContentId(yangLibrary);
    auto contentIdNode = yangLibrary.findPath("/ietf-yang-library:yang-library/content-id");
    if (!contentId || !contentIdNode || !contentIdNode->isTerm()) {
        return std::nullopt;
    }
    try {
        contentIdNode->asTerm().changeValue(*contentId);
    } catch (const std::exception&) {
        return std::nullopt;
    }
    return yangLibrary;
}

bool yangLibraryContentIdMatches(const libyang::DataNode& yangLibrary)
{
    const auto computed = moduleSetContentId(yangLibrary);
    if (!computed) {
        return false;
    }
    for (auto child : yangLibrary.immediateChildren()) {
        if (child.schema().name() == "content-id" && child.isTerm()) {
            return child.asTerm().valueStr() == *computed;
        }
    }
    return false;
}

Result<std::vector<std::string>> dependencyOrder(libyang::Context& context,
    const std::vector<std::string>& modules)
{
    const ly_ctx* ctx = retrieveContext(context);
    const std::set<std::string> available(modules.begin(), modules.end());
    std::set<std::string> done;
    std::set<std::string> visiting;
    std::vector<std::string> ordered;
    std::optional<std::string> cycle;

    std::function<void(const std::string&)> visit = [&](const std::string& name) {
        if (cycle || done.contains(name) || !available.contains(name)) {
            return;
        }
        if (!visiting.insert(name).second) {
            cycle = std::format("dependency cycle involving module '{}'", name);
            return;
        }
        const lys_module* module = ly_ctx_get_module_latest(ctx, name.c_str());
        if (module && module->parsed) {
            LYA_COUNT_T i;
            LYA_FOR(module->parsed->imports, i)
            {
                if (module->parsed->imports[i].name) {
                    visit(module->parsed->imports[i].name);
                }
            }
            LYA_FOR(module->parsed->includes, i)
            {
                if (module->parsed->includes[i].name) {
                    visit(module->parsed->includes[i].name);
                }
            }
        }
        visiting.erase(name);
        done.insert(name);
        ordered.push_back(name);
    };

    for (const auto& module : modules) {
        visit(module);
        if (cycle) {
            return fail(*cycle);
        }
    }
    return ordered;
}

} // namespace stelleri
