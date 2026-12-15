#include "client/Netconf.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>
#include <nc_client.h>
#include <pwd.h>
#include <unistd.h>

#include <exception>
#include <filesystem>

namespace stelleri::client {
namespace {

Error wrap(std::string_view action, const std::exception& exception)
{
    return Error{std::string(action) + ": " + exception.what()};
}

} // namespace

NetconfSession::NetconfSession(std::unique_ptr<libnetconf::client::Session> session,
    std::optional<libyang::Context> context)
    : context_(std::move(context))
    , session_(std::move(session))
{
}

NetconfSession::~NetconfSession() = default;
NetconfSession::NetconfSession(NetconfSession&& other) noexcept = default;
NetconfSession& NetconfSession::operator=(NetconfSession&& other) noexcept = default;

Result<NetconfSession> NetconfSession::connectUnix(const std::string& path,
    const std::string& yangDir)
{
    try {
        // The unix client sends its user name to the server before the NETCONF
        // hello; the server waits for it (nc_accept_unix_read_username).
        passwd* pw = ::getpwuid(::geteuid());
        if (pw == nullptr) {
            return fail("cannot determine the user name");
        }
        if (nc_client_unix_set_username(pw->pw_name) != 0) {
            return fail("cannot set the NETCONF unix user name");
        }

        // Give libyang an explicit module search path: with the default one it
        // cannot even load its own modules on a system without installed YANG
        // modules, and it would search the current directory.
        std::optional<libyang::Context> context;
        if (!yangDir.empty()) {
            const std::filesystem::path directory(yangDir);
            if (nc_client_set_schema_searchpath(directory.c_str()) != 0) {
                return fail("cannot set the NETCONF schema search path");
            }
            const auto libyangModules = directory / "libyang";
            context.emplace(
                std::filesystem::exists(libyangModules)
                    ? std::make_optional(libyangModules)
                    : std::nullopt,
                libyang::ContextOptions::DisableSearchCwd);
            for (const auto* subdirectory : {"ietf", "iana", "libnetconf2", "openconfig"}) {
                if (std::filesystem::exists(directory / subdirectory)) {
                    context->setSearchDir(directory / subdirectory);
                }
            }
            context->setSearchDir(directory);
        }

        // A copy of the context is kept: the session holds a raw ly_ctx
        // pointer that must stay valid until the session is destroyed.
        auto session = libnetconf::client::Session::connectSocket(path, context);
        if (!session) {
            return fail("cannot connect to NETCONF socket '" + path + "'");
        }
        return NetconfSession(std::move(session), std::move(context));
    } catch (const std::exception& exception) {
        return std::unexpected(
            wrap("cannot connect to NETCONF socket '" + path + "'", exception));
    }
}

Result<std::string> NetconfSession::getConfig()
{
    try {
        auto data = session_->get();
        if (!data) {
            return std::string{};
        }
        auto xml = data->printStr(libyang::DataFormat::XML, libyang::PrintFlags::Siblings);
        if (!xml) {
            return fail("cannot serialize the running configuration");
        }
        return *xml;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read the running configuration", exception));
    }
}

Result<std::string> NetconfSession::getOperational(const std::string& xpath)
{
    try {
        const std::optional<std::string> filter
            = xpath.empty() ? std::nullopt : std::make_optional(xpath);
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational, filter);
        if (!data) {
            return std::string{};
        }
        auto xml = data->printStr(libyang::DataFormat::XML, libyang::PrintFlags::Siblings);
        if (!xml) {
            return fail("cannot serialize the operational data");
        }
        return *xml;
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot read operational data", exception));
    }
}

Result<> NetconfSession::applyConfig(const std::string& xml)
{
    try {
        session_->editConfig(libnetconf::Datastore::Candidate,
            libnetconf::EditDefaultOp::Merge, libnetconf::EditTestOpt::TestSet,
            libnetconf::EditErrorOpt::Stop, xml);
        session_->commit();
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot apply the configuration", exception));
    }
}

Result<> NetconfSession::discard()
{
    try {
        session_->discard();
        return {};
    } catch (const std::exception& exception) {
        return std::unexpected(wrap("cannot discard the candidate configuration", exception));
    }
}

} // namespace stelleri::client
