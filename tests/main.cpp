// Test binary entry point: enables the libnetconf2 and libyang loggers so
// failing tests carry full library diagnostics. ctest hides the output of
// passing tests, so the noise only shows up where it is useful.

#include <libnetconf2/log.h>

#include <libyang-cpp/Utils.hpp>

#include <libyang/log.h>

#include <format>
#include <gtest/gtest.h>

int main(int argc, char** argv)
{
    // nc_verbosity() also sets the internal libyang level, but libyang must
    // be set afterwards (see libnetconf2's log.h), and its debug level only
    // prints once the debug groups are selected. ly_log_dbg_groups() has no
    // libyang-cpp binding, hence the direct C call. The DICT group is left
    // out: it logs every interned string and makes the suite crawl.
    nc_verbosity(NC_VERB_DEBUG);
    libyang::setLogLevel(libyang::LogLevel::Debug);
    ly_log_dbg_groups(LY_LDGXPATH | LY_LDGDEPSETS);

    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}