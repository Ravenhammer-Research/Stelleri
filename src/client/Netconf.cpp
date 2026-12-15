#include "client/Netconf.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <exception>

namespace stelleri::client {
namespace {

Error wrap(std::string_view action, const std::exception& exception)
{
    return Error{std::string(action) + ": " + exception.what()};
}

} // namespace

NetconfSession::NetconfSession(std::unique_ptr<libnetconf::client::Session> session)
    : session_(std::move(session))
{
}

NetconfSession::~NetconfSession() = default;
NetconfSession::NetconfSession(NetconfSession&& other) noexcept = default;
NetconfSession& NetconfSession::operator=(NetconfSession&& other) noexcept = default;

Result<NetconfSession> NetconfSession::connectUnix(const std::string& path)
{
    try {
        auto session = libnetconf::client::Session::connectSocket(path);
        if (!session) {
            return fail("cannot connect to NETCONF socket '" + path + "'");
        }
        return NetconfSession(std::move(session));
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
