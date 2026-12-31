#include <gtest/gtest.h>

#include <fcntl.h>
#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

#include "sparv/process.hpp"

TEST(Spawn, RunsACommand) {
  sparv::SpawnOptions options;
  options.argv = {"/bin/sh", "-c", "exit 0"};
  auto pid = sparv::spawn(options);
  ASSERT_TRUE(pid.has_value()) << pid.error().describe();
  int status = 0;
  ASSERT_EQ(::waitpid(*pid, &status, 0), *pid);
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(Spawn, ReportsExecFailure) {
  sparv::SpawnOptions options;
  options.argv = {"/definitely/not/here"};
  auto pid = sparv::spawn(options);
  EXPECT_FALSE(pid.has_value());
  EXPECT_EQ(pid.error().code, sparv::ErrorCode::not_found);
}

TEST(Spawn, RejectsEmptyCommandLine) {
  sparv::SpawnOptions options;
  EXPECT_FALSE(sparv::spawn(options).has_value());
}

TEST(Spawn, AppliesWorkingDirectoryAndRedirection) {
  const auto directory = std::filesystem::temp_directory_path();
  const auto output_path = directory / std::format("sparv-spawn-{}.out", ::getpid());
  const int output_fd = ::open(output_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  ASSERT_GE(output_fd, 0);

  sparv::SpawnOptions options;
  options.argv = {"/bin/pwd"};
  options.working_directory = directory.string();
  options.stdout_fd = output_fd;
  auto pid = sparv::spawn(options);
  ::close(output_fd);
  ASSERT_TRUE(pid.has_value()) << pid.error().describe();

  int status = 0;
  ASSERT_EQ(::waitpid(*pid, &status, 0), *pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  std::ifstream input(output_path);
  std::string line;
  std::getline(input, line);
  EXPECT_EQ(std::filesystem::canonical(directory).string(), line);
  std::filesystem::remove(output_path);
}

TEST(ResolveExecutable, FindsCommandsInPath) {
  auto resolved = sparv::resolve_executable("sh");
  ASSERT_TRUE(resolved.has_value()) << resolved.error().describe();
  EXPECT_EQ(resolved->find("/sh"), resolved->size() - 3);
}

TEST(ResolveExecutable, ReturnsAbsolutePathsUnchanged) {
  auto resolved = sparv::resolve_executable("/bin/sh");
  ASSERT_TRUE(resolved.has_value()) << resolved.error().describe();
  EXPECT_EQ(*resolved, "/bin/sh");
}

TEST(ResolveIdentity, ResolvesRoot) {
  auto identity = sparv::resolve_identity("root", "");
  ASSERT_TRUE(identity.has_value()) << identity.error().describe();
  EXPECT_EQ(identity->uid, 0U);
  EXPECT_EQ(identity->user, "root");
}

TEST(ResolveIdentity, RejectsUnknownUser) {
  auto identity = sparv::resolve_identity("sparv-no-such-user", "");
  EXPECT_FALSE(identity.has_value());
  EXPECT_EQ(identity.error().code, sparv::ErrorCode::not_found);
}
