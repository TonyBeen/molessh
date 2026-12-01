#pragma once

#include "molessh/common.hpp"

#include <libssh2_sftp.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <istream>
#include <string>
#include <string_view>
#include <vector>

#include "molessh/ssh_client.hpp"

namespace molessh {

struct ScpEndpointSpec {
    bool isRemote{false};
    std::string user;
    std::string target;
    std::string path;
};

enum class ScpDirection {
    kUpload = 0,
    kDownload = 1
};

struct ScpTransferPlan {
    ScpDirection direction{ScpDirection::kUpload};
    std::string remoteUser;
    std::string remoteTarget;
    std::string localPath;
    std::string remotePath;
    bool recursive{false};
    bool preserve{false};
    bool resume{false};
    bool quiet{false};
};

/**
 * Parse a CLI source or destination argument as either local path or [user@]target[:port]:path.
 * Handles Windows drive letters (e.g. C:\foo), explicit local prefixes (/, ./, ../, ~/),
 * and bracketed IPv6 remote endpoints (e.g. alice@[2001:db8::1]:20022:/var/www/app).
 */
bool ParseScpTarget(std::string_view arg, ScpEndpointSpec& out);

/**
 * Build a validated upload/download plan from src and dst CLI arguments.
 * Rejects local-to-local and remote-to-remote transfers with a clear error message.
 */
bool PlanScpTransfer(std::string_view srcArg, std::string_view dstArg, ScpTransferPlan& outPlan, std::string& errMsg);

/**
 * Validate a single directory entry name returned by a remote SFTP server to prevent path traversal.
 */
[[nodiscard]] bool IsSafeRemoteEntryName(std::string_view name) noexcept;

/**
 * Join entryName safely under baseDir, rejecting traversal or path separators.
 */
bool ResolveSafeLocalChildPath(const std::filesystem::path& baseDir, std::string_view entryName,
                               std::filesystem::path& outChild);

/**
 * Normalize a remote POSIX SFTP path relative to cwd (handling '.', '..', and duplicate slashes).
 */
[[nodiscard]] std::string NormalizeRemotePath(std::string_view cwd, std::string_view input);

/**
 * Tokenize an interactive/batch SFTP shell command line supporting quotes and backslash escapes.
 */
bool TokenizeSftpCommand(std::string_view line, std::vector<std::string>& outTokens, std::string& errMsg);

struct SftpUploadCallbacks {
    // Returns > 0 bytes written, or <= 0 on error (with errOut set).
    std::function<int64_t(const char* data, size_t len, std::string& errOut)> writeChunk;
    // Closes the remote file handle; returns false on delayed close/commit error.
    std::function<bool(std::string& errOut)> closeRemote;
    std::function<void(uint64_t sentBytes, uint64_t totalBytes, double elapsedSec, bool finalLine)> onProgress;
};

struct SftpDownloadCallbacks {
    // Opens the remote file handle and optionally seeks to seekOffset before touching local files.
    std::function<bool(uint64_t seekOffset, std::string& errOut)> openRemote;
    // Reads into buf: > 0 bytes read, 0 on EOF, < 0 on error (with errOut set).
    std::function<int64_t(char* buf, size_t cap, std::string& errOut)> readChunk;
    // Closes the remote file handle; returns false on error.
    std::function<bool(std::string& errOut)> closeRemote;
    std::function<void(uint64_t readBytes, uint64_t totalBytes, double elapsedSec, bool finalLine)> onProgress;
};

/**
 * Core SFTP upload loop: strictly propagates local stream I/O errors and remote close errors.
 */
bool ExecuteSftpUploadTransfer(std::istream& input, uint64_t totalSize, uint64_t resumeOffset,
                               const std::atomic<bool>& running, const SftpUploadCallbacks& callbacks,
                               uint64_t& outTotalSent, std::string& errOut);

/**
 * Core SFTP download loop: opens remote file before creating/touching local files, writes non-resume
 * downloads to a staging file in the destination directory, and atomically replaces destPath on success.
 */
bool ExecuteSftpDownloadTransfer(const std::filesystem::path& destPath, uint64_t totalSize, bool resume,
                                 const std::atomic<bool>& running, const SftpDownloadCallbacks& callbacks,
                                 uint64_t& outTotalRead, bool& outAlreadyComplete, std::string& errOut);

class SshSftpClient {
public:
    SshSftpClient(SshClient& sshClient, std::atomic<bool>& runningFlag);
    ~SshSftpClient();

    SshSftpClient(const SshSftpClient&) = delete;
    SshSftpClient& operator=(const SshSftpClient&) = delete;

    bool init();
    void shutdown();

    bool runScp(const ScpTransferPlan& plan);
    bool runSftpShell(const std::string& batchFile = {}, bool quiet = false);

    bool uploadFile(const std::filesystem::path& localFile, const std::string& remotePath, bool preserve, bool resume,
                    bool quiet);
    bool downloadFile(const std::string& remotePath, const std::filesystem::path& localTarget, bool preserve,
                      bool resume, bool quiet);
    bool uploadRecursive(const std::filesystem::path& localDir, const std::string& remoteDir, bool preserve,
                         bool resume, bool quiet, int depth = 0);
    bool downloadRecursive(const std::string& remoteDir, const std::filesystem::path& localDir, bool preserve,
                           bool resume, bool quiet, int depth = 0);

    [[nodiscard]] const std::string& remoteCwd() const noexcept { return m_remoteCwd; }
    [[nodiscard]] const std::filesystem::path& localCwd() const noexcept { return m_localCwd; }

private:
    template <typename Fn>
    int callBlockingRc(Fn&& fn);

    template <typename Ptr, typename Fn>
    Ptr* callBlockingPtr(Fn&& fn);

    bool statRemote(const std::string& remotePath, LIBSSH2_SFTP_ATTRIBUTES& attrs, unsigned long* sftpErr = nullptr);
    bool ensureRemoteDir(const std::string& remoteDir, unsigned long mode = 0755);
    bool closeHandle(LIBSSH2_SFTP_HANDLE* handle);
    bool executeSftpCommand(const std::vector<std::string>& tokens, bool quiet, bool& shouldExit);
    [[nodiscard]] std::string lastSftpErrorString() const;

    SshClient& m_sshClient;
    std::atomic<bool>& m_running;
    LIBSSH2_SFTP* m_sftp{nullptr};
    std::string m_remoteCwd{"."};
    std::filesystem::path m_localCwd;
};

}  // namespace molessh
