#include "core/YangLibrary.hpp"

#include <libyang/libyang.h>

#include <cstring>
#include <format>
#include <functional>
#include <set>

namespace stelleri {

std::optional<libyang::DataNode> generateYangLibrary(libyang::Context& context)
{
    ly_ctx* ctx = retrieveContext(context);
    lyd_node* data = nullptr;
    if (ly_ctx_get_yanglib_data(ctx, &data, "%u", ly_ctx_get_change_count(ctx)) != LY_SUCCESS) {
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

    // Every module entry needs a location to be valid yang-library data.
    ly_set* set = nullptr;
    if (lyd_find_xpath(data,
            "/ietf-yang-library:yang-library/module-set/module[not(location)] | " "/ietf-yang-library:yang-library/module-set/import-only-module[not(location)]",
            &set)
        == LY_SUCCESS) {
        for (uint32_t i = 0; i < set->count; ++i) {
            [[maybe_unused]] const auto added = lyd_new_term(set->dnodes[i], nullptr, "location", "file://@internal", 0, nullptr);
        }
        ly_set_free(set, nullptr);
    }

    return libyang::wrapRawNode(data);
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
