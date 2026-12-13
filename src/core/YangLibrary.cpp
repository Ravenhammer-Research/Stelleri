#include "core/YangLibrary.hpp"

#include <libyang/libyang.h>

#include <cstring>

namespace netrepo {

std::optional<libyang::DataNode> generateYangLibrary(libyang::Context& context)
{
    ly_ctx* ctx = retrieveContext(context);
    lyd_node* data = nullptr;
    if (ly_ctx_get_yanglib_data(ctx, &data, "%u", ly_ctx_get_change_count(ctx)) != LY_SUCCESS) {
        return std::nullopt;
    }

    // sysrepo appends the supported datastores; netrepo supports the same four.
    for (const char* datastore : {"ietf-datastores:running", "ietf-datastores:candidate",
             "ietf-datastores:startup", "ietf-datastores:operational"}) {
        const std::string path = std::string("datastore[name='") + datastore + "']/schema";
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
            "/ietf-yang-library:yang-library/module-set/module[not(location)] | "
            "/ietf-yang-library:yang-library/module-set/import-only-module[not(location)]",
            &set)
        == LY_SUCCESS) {
        for (uint32_t i = 0; i < set->count; ++i) {
            (void)lyd_new_term(set->dnodes[i], nullptr, "location", "file://@internal", 0, nullptr);
        }
        ly_set_free(set, nullptr);
    }

    return libyang::wrapRawNode(data);
}

} // namespace netrepo
