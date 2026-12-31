#include <gtest/gtest.h>

#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#include "sparv/config.hpp"

namespace {

class TempDir {
public:
  TempDir() {
    path_ = std::filesystem::temp_directory_path() /
            std::format("sparv-test-{}-{}", ::getpid(), counter_++);
    std::filesystem::create_directories(path_);
  }
  ~TempDir() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }
  TempDir(const TempDir&) = delete;
  TempDir& operator=(const TempDir&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const { return path_; }

private:
  std::filesystem::path path_;
  static inline int counter_{0};
};

void write_file(const std::filesystem::path& path, std::string_view content) {
  std::filesystem::create_directories(path.parent_path());
  std::ofstream output(path);
  output << content;
}

} // namespace

TEST(SplitArgv, HandlesQuotesAndEscapes) {
  auto result = sparv::split_argv(R"(/bin/echo "hello world" 'single quoted' plain\ arg "")");
  ASSERT_TRUE(result.has_value()) << result.error().describe();
  EXPECT_EQ(*result, (std::vector<std::string>{"/bin/echo", "hello world", "single quoted",
                                               "plain arg", ""}));
}

TEST(SplitArgv, RejectsUnterminatedQuote) {
  EXPECT_FALSE(sparv::split_argv("\"unterminated").has_value());
  EXPECT_FALSE(sparv::split_argv("'unterminated").has_value());
}

TEST(SplitArgv, RejectsTrailingBackslash) {
  EXPECT_FALSE(sparv::split_argv("echo foo\\").has_value());
}

TEST(ParseBoolean, AcceptsCommonSpellings) {
  EXPECT_TRUE(*sparv::parse_boolean("yes"));
  EXPECT_TRUE(*sparv::parse_boolean("TRUE"));
  EXPECT_TRUE(*sparv::parse_boolean("1"));
  EXPECT_FALSE(*sparv::parse_boolean("off"));
  EXPECT_FALSE(*sparv::parse_boolean("No"));
  EXPECT_FALSE(sparv::parse_boolean("maybe").has_value());
}

TEST(ParseDuration, HandlesSuffixes) {
  EXPECT_EQ(*sparv::parse_duration_ms("30"), 30'000U);
  EXPECT_EQ(*sparv::parse_duration_ms("250ms"), 250U);
  EXPECT_EQ(*sparv::parse_duration_ms("1min"), 60'000U);
  EXPECT_EQ(*sparv::parse_duration_ms("2h"), 7'200'000U);
  EXPECT_FALSE(sparv::parse_duration_ms("abc").has_value());
  EXPECT_FALSE(sparv::parse_duration_ms("").has_value());
}

TEST(UnitKind, MapsSuffixes) {
  EXPECT_EQ(sparv::unit_kind_from_name("nginx.service"), sparv::UnitKind::service);
  EXPECT_EQ(sparv::unit_kind_from_name("www.jail"), sparv::UnitKind::jail);
  EXPECT_EQ(sparv::unit_kind_from_name("db.vm"), sparv::UnitKind::vm);
  EXPECT_EQ(sparv::unit_kind_from_name("multi-user.target"), sparv::UnitKind::target);
  EXPECT_EQ(sparv::unit_kind_from_name("da0.device"), sparv::UnitKind::device);
  EXPECT_EQ(sparv::unit_kind_from_name("usr-src.zfs"), sparv::UnitKind::zfs);
  EXPECT_EQ(sparv::unit_kind_from_name("foo.conf"), sparv::UnitKind::unknown);
}

TEST(LoadUnitFile, ParsesSectionsAndDropins) {
  TempDir temporary;
  const auto unit_path = temporary.path() / "demo.service";
  write_file(unit_path, R"([Unit]
Description=Original
After=base.target
Requires=base.target

[Service]
Type=oneshot
ExecStart=/bin/true
Environment=A=1
Restart=on-failure
TimeoutStartSec=5

[Install]
WantedBy=multi-user.target
)");
  write_file(temporary.path() / "demo.service.d" / "10-override.conf", R"([Unit]
Description=Overridden
After=
After=foo.target

[Service]
Environment=B=2
ExecStart=
ExecStart=/bin/echo "hello world"
)");

  auto loaded = sparv::load_unit_file(unit_path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  const auto& unit = loaded->unit;
  EXPECT_EQ(unit.name, "demo.service");
  EXPECT_EQ(unit.kind, sparv::UnitKind::service);
  EXPECT_EQ(unit.description, "Overridden");
  EXPECT_EQ(unit.after, (std::vector<std::string>{"foo.target"}));
  EXPECT_EQ(unit.requires_units, (std::vector<std::string>{"base.target"}));
  EXPECT_EQ(unit.service.type, sparv::ServiceType::oneshot);
  ASSERT_EQ(unit.service.exec_start.size(), 2U);
  EXPECT_EQ(unit.service.exec_start[0], "/bin/echo");
  EXPECT_EQ(unit.service.exec_start[1], "hello world");
  EXPECT_EQ(unit.service.environment.at("A"), "1");
  EXPECT_EQ(unit.service.environment.at("B"), "2");
  EXPECT_EQ(unit.service.restart, sparv::RestartPolicy::on_failure);
  EXPECT_EQ(unit.service.timeout_start_ms, 5'000U);
  EXPECT_EQ(unit.install.wanted_by, (std::vector<std::string>{"multi-user.target"}));
}

TEST(LoadUnitFile, RejectsMultipleExecStart) {
  TempDir temporary;
  const auto unit_path = temporary.path() / "multi.service";
  write_file(unit_path, R"([Service]
ExecStart=/bin/true
ExecStart=/bin/false
)");
  auto loaded = sparv::load_unit_file(unit_path);
  ASSERT_FALSE(loaded.has_value());
  EXPECT_EQ(loaded.error().code, sparv::ErrorCode::not_supported);
}

TEST(LoadUnitFile, ParsesSocketSection) {
  TempDir temporary;
  const auto socket_path = temporary.path() / "echo.socket";
  write_file(socket_path, R"([Socket]
ListenStream=/var/run/echo.sock
ListenStream=/var/run/echo-extra.sock
ListenDatagram=/var/run/echo.dgram
Service=echo.service
SocketMode=0600
)");
  auto loaded = sparv::load_unit_file(socket_path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_EQ(loaded->unit.kind, sparv::UnitKind::socket);
  EXPECT_EQ(loaded->unit.socket.listen_stream,
            (std::vector<std::string>{"/var/run/echo.sock", "/var/run/echo-extra.sock"}));
  EXPECT_EQ(loaded->unit.socket.listen_datagram, (std::vector<std::string>{"/var/run/echo.dgram"}));
  EXPECT_EQ(loaded->unit.socket.service, "echo.service");
  EXPECT_EQ(loaded->unit.socket.socket_mode, 0600U);
}

TEST(LoadUnitFile, ParsesTimerSection) {
  TempDir temporary;
  const auto timer_path = temporary.path() / "tick.timer";
  write_file(timer_path, R"([Timer]
OnBootSec=5
OnActiveSec=250ms
OnUnitActiveSec=2min
Unit=tick.service
)");
  auto loaded = sparv::load_unit_file(timer_path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_EQ(loaded->unit.kind, sparv::UnitKind::timer);
  ASSERT_TRUE(loaded->unit.timer.on_boot_ms.has_value());
  EXPECT_EQ(*loaded->unit.timer.on_boot_ms, 5000U);
  ASSERT_TRUE(loaded->unit.timer.on_active_ms.has_value());
  EXPECT_EQ(*loaded->unit.timer.on_active_ms, 250U);
  ASSERT_TRUE(loaded->unit.timer.on_unit_active_ms.has_value());
  EXPECT_EQ(*loaded->unit.timer.on_unit_active_ms, 120'000U);
  EXPECT_EQ(loaded->unit.timer.unit, "tick.service");
}

TEST(LoadUnitFile, ParsesConsoleService) {
  TempDir temporary;
  const auto path = temporary.path() / "getty.service";
  write_file(path, R"([Service]
Type=simple
ExecStart=/usr/libexec/getty 3wire ttyu0
Console=yes
)");
  auto loaded = sparv::load_unit_file(path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_TRUE(loaded->unit.service.console);
}

TEST(LoadUnitFile, ParsesDeviceSection) {
  TempDir temporary;
  const auto device_path = temporary.path() / "da0.device";
  write_file(device_path, R"([Unit]
Description=iSCSI disk

[Device]
Match=system=DEVFS
Match=subsystem=CDEV cdev=da0
StopOnDetach=yes
)");
  auto loaded = sparv::load_unit_file(device_path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_EQ(loaded->unit.kind, sparv::UnitKind::device);
  EXPECT_EQ(loaded->unit.device.match,
            (std::vector<std::string>{"system=DEVFS", "subsystem=CDEV", "cdev=da0"}));
  EXPECT_TRUE(loaded->unit.device.stop_on_detach);
}

TEST(LoadUnitFile, ParsesDatasetSection) {
  TempDir temporary;
  const auto dataset_path = temporary.path() / "src.zfs";
  write_file(dataset_path, R"([Unit]
Description=Source tree

[Dataset]
Dataset=zroot/usr/src
Create=yes
Mount=no
)");
  auto loaded = sparv::load_unit_file(dataset_path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_EQ(loaded->unit.kind, sparv::UnitKind::zfs);
  EXPECT_EQ(loaded->unit.dataset.dataset, "zroot/usr/src");
  EXPECT_TRUE(loaded->unit.dataset.create);
  EXPECT_FALSE(loaded->unit.dataset.mount);
}

TEST(LoadUnitFile, WarnsAboutIncompleteDeviceAndDatasetUnits) {
  TempDir temporary;
  write_file(temporary.path() / "lonely.device", "[Device]\n");
  write_file(temporary.path() / "lonely.zfs", "[Dataset]\n");

  auto loaded = sparv::load_units(temporary.path());
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_EQ(loaded->warnings.size(), 2U);
}

TEST(LoadUnits, PullsInWantsDirectories) {
  TempDir temporary;
  write_file(temporary.path() / "work.target", "[Unit]\nDescription=work\n");
  write_file(temporary.path() / "a.service", "[Service]\nExecStart=/bin/true\n");
  std::filesystem::create_directories(temporary.path() / "work.target.wants");
  std::filesystem::create_symlink("../a.service",
                                  temporary.path() / "work.target.wants" / "a.service");

  auto loaded = sparv::load_units(temporary.path());
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  const auto& target = loaded->units.at("work.target");
  EXPECT_EQ(target.wants, (std::vector<std::string>{"a.service"}));
}

TEST(LoadUnitFile, KeepsJailAndVmKeysRaw) {
  TempDir temporary;
  const auto jail_path = temporary.path() / "www.jail";
  write_file(jail_path, R"([Jail]
path=/usr/jails/www
host.hostname=www.example.com
allow.raw_sockets=1
)");
  auto loaded = sparv::load_unit_file(jail_path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_EQ(loaded->unit.kind, sparv::UnitKind::jail);
  EXPECT_EQ(loaded->unit.jail.at("path"), "/usr/jails/www");
  EXPECT_EQ(loaded->unit.jail.at("allow.raw_sockets"), "1");
}

TEST(LoadUnits, ReadsDirectoryAndReportsWarnings) {
  TempDir temporary;
  write_file(temporary.path() / "a.service", "[Service]\nExecStart=/bin/true\n");
  write_file(temporary.path() / "b.target", "[Unit]\nDescription=target\n");
  write_file(temporary.path() / "ignored.conf", "not a unit");

  auto loaded = sparv::load_units(temporary.path());
  ASSERT_TRUE(loaded.has_value()) << loaded.error().describe();
  EXPECT_EQ(loaded->units.size(), 2U);
  EXPECT_TRUE(loaded->units.contains("a.service"));
  EXPECT_TRUE(loaded->units.contains("b.target"));
}

TEST(LoadUnits, FailsOnMissingDirectory) {
  auto loaded = sparv::load_units("/definitely/not/a/unit/directory");
  ASSERT_FALSE(loaded.has_value());
  EXPECT_EQ(loaded.error().code, sparv::ErrorCode::not_found);
}
