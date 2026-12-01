#include "molessh/common.hpp"
#include <catch2/catch.hpp>
#include "molessh/sftp_client.hpp"
#include "molessh/ssh_client.hpp"
#include "molessh/terminal_guard.hpp"
#include "molessh/utf8_path.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <streambuf>
#include <string>
#include <vector>

#if !defined(MOLESSH_OS_WINDOWS)
#include <sys/stat.h>
#endif

namespace {

int g_failures = 0;

void Expect(bool cond, const std::string& msg) {
    INFO(msg);
    CHECK(cond);
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++g_failures;
    }
}

void TestParseScpTarget() {
    using molessh::ParseScpTarget;
    using molessh::ScpEndpointSpec;

    ScpEndpointSpec spec{};

    // Local paths (including Windows drive letters)
    Expect(ParseScpTarget("./app.tar.gz", spec) && !spec.isRemote && spec.path == "./app.tar.gz",
           "Relative ./ path must parse as local");
    Expect(ParseScpTarget("/tmp/data.bin", spec) && !spec.isRemote && spec.path == "/tmp/data.bin",
           "Absolute POSIX path must parse as local");
    Expect(ParseScpTarget("~/docs/report.pdf", spec) && !spec.isRemote && spec.path == "~/docs/report.pdf",
           "Home-relative ~/ path must parse as local");
    Expect(ParseScpTarget("plain_file.txt", spec) && !spec.isRemote && spec.path == "plain_file.txt",
           "Plain filename without colon must parse as local");
    Expect(ParseScpTarget("C:\\Users\\alice\\file.txt", spec) && !spec.isRemote,
           "Windows backslash drive path must parse as local");
    Expect(ParseScpTarget("D:/work/build.zip", spec) && !spec.isRemote,
           "Windows forward-slash drive path must parse as local");
    Expect(ParseScpTarget("E:", spec) && !spec.isRemote, "Bare Windows drive letter must parse as local");

    // Alias / node_id remotes
    Expect(ParseScpTarget("prod-web:/var/www/app.tgz", spec) && spec.isRemote && spec.user.empty() &&
               spec.target == "prod-web" && spec.path == "/var/www/app.tgz",
           "Alias remote path mismatch");
    Expect(ParseScpTarget("alice@mole-abc:/tmp/", spec) && spec.isRemote && spec.user == "alice" &&
               spec.target == "mole-abc" && spec.path == "/tmp/",
           "user@node_id remote path mismatch");
    Expect(ParseScpTarget("web-01:", spec) && spec.isRemote && spec.target == "web-01" && spec.path == ".",
           "Trailing colon remote should default path to '.'");

    // Direct IPv4 with/without direct port
    Expect(ParseScpTarget("alice@203.0.113.5:20022:/var/www/app", spec) && spec.isRemote && spec.user == "alice" &&
               spec.target == "203.0.113.5:20022" && spec.path == "/var/www/app",
           "Direct IPv4 with port remote mismatch");
    Expect(ParseScpTarget("203.0.113.5:/tmp/x", spec) && spec.isRemote && spec.user.empty() &&
               spec.target == "203.0.113.5" && spec.path == "/tmp/x",
           "Direct IPv4 without port remote mismatch");

    // Direct IPv6 with/without direct port
    Expect(ParseScpTarget("alice@[2001:db8::1]:20022:/tmp/x", spec) && spec.isRemote && spec.user == "alice" &&
               spec.target == "[2001:db8::1]:20022" && spec.path == "/tmp/x",
           "Direct bracketed IPv6 with port mismatch");
    Expect(ParseScpTarget("[::1]:/tmp/y", spec) && spec.isRemote && spec.user.empty() &&
               spec.target == "[::1]" && spec.path == "/tmp/y",
           "Direct bracketed IPv6 without port mismatch");
}

void TestPlanScpTransfer() {
    using molessh::PlanScpTransfer;
    using molessh::ScpDirection;
    using molessh::ScpTransferPlan;

    ScpTransferPlan plan{};
    std::string err;

    Expect(PlanScpTransfer("./local.tgz", "alice@prod-web:/tmp/", plan, err) &&
               plan.direction == ScpDirection::kUpload && plan.remoteUser == "alice" &&
               plan.remoteTarget == "prod-web" && plan.localPath == "./local.tgz" && plan.remotePath == "/tmp/",
           "Upload plan mismatch: " + err);

    Expect(PlanScpTransfer("bob@[2001:db8::2]:20022:/etc/hosts", "C:\\temp\\hosts", plan, err) &&
               plan.direction == ScpDirection::kDownload && plan.remoteUser == "bob" &&
               plan.remoteTarget == "[2001:db8::2]:20022" && plan.remotePath == "/etc/hosts" &&
               plan.localPath == "C:\\temp\\hosts",
           "Download plan mismatch: " + err);

    Expect(!PlanScpTransfer("./a.txt", "/tmp/b.txt", plan, err), "Local-to-local must be rejected");
    Expect(!PlanScpTransfer("a:/tmp/1", "b:/tmp/2", plan, err), "Remote-to-remote must be rejected");
}

void TestPathSafetyAndNormalization() {
    using molessh::IsSafeRemoteEntryName;
    using molessh::NormalizeRemotePath;
    using molessh::ResolveSafeLocalChildPath;

    Expect(IsSafeRemoteEntryName("file.txt"), "Regular filename must be safe");
    Expect(IsSafeRemoteEntryName(".env"), "Dotfile must be safe");
    Expect(!IsSafeRemoteEntryName(""), "Empty name must be rejected");
    Expect(!IsSafeRemoteEntryName("."), "'.' entry must be rejected");
    Expect(!IsSafeRemoteEntryName(".."), "'..' entry must be rejected");
    Expect(!IsSafeRemoteEntryName("../evil"), "Parent traversal must be rejected");
    Expect(!IsSafeRemoteEntryName("sub/file"), "Slash in entry name must be rejected");
    Expect(!IsSafeRemoteEntryName("sub\\file"), "Backslash in entry name must be rejected");

    const std::filesystem::path base = std::filesystem::path("base") / "dl";
    std::filesystem::path child;
    Expect(ResolveSafeLocalChildPath(base, "archive.zip", child) &&
               child == (base / "archive.zip").lexically_normal(),
           "Safe child path join mismatch");
    Expect(!ResolveSafeLocalChildPath(base, "../../etc/passwd", child),
           "Traversal child path must be blocked");

    Expect(NormalizeRemotePath("/home/alice", "docs/../file.txt") == "/home/alice/file.txt",
           "Relative normalization failed");
    Expect(NormalizeRemotePath("/home/alice", "/var/log/") == "/var/log",
           "Absolute override normalization failed");
    Expect(NormalizeRemotePath("/", "../../etc") == "/etc",
           "Root clamp normalization failed");
}

void TestTokenizeSftpCommand() {
    using molessh::TokenizeSftpCommand;

    std::vector<std::string> tokens;
    std::string err;

    Expect(TokenizeSftpCommand("get \"/tmp/my file.txt\" \"local copy.txt\"", tokens, err) && tokens.size() == 3 &&
               tokens[0] == "get" && tokens[1] == "/tmp/my file.txt" && tokens[2] == "local copy.txt",
           "Double-quoted tokenization failed");

    Expect(TokenizeSftpCommand("put 'a b.bin' remote\\ name.bin\r", tokens, err) && tokens.size() == 3 &&
               tokens[0] == "put" && tokens[1] == "a b.bin" && tokens[2] == "remote name.bin",
           "Single-quoted / escaped space tokenization failed");

    Expect(!TokenizeSftpCommand("get \"unclosed", tokens, err), "Unclosed quote must fail");
}

std::string ReadFileText(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

void WriteFileText(const std::filesystem::path& p, const std::string& content) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

void TestDownloadAtomicityAndRemoteFirst(const std::filesystem::path& tmpDir) {
    using molessh::ExecuteSftpDownloadTransfer;
    using molessh::SftpDownloadCallbacks;

    const std::filesystem::path dest = tmpDir / "target.dat";
    WriteFileText(dest, "ORIGINAL_DATA");
    const std::atomic<bool> running{true};

    // 1. Remote open failure must NEVER truncate/modify existing local target or leave staging files.
    {
        bool touchedAfterOpen = false;
        SftpDownloadCallbacks cb{};
        cb.openRemote = [&](uint64_t, std::string& errOut) {
            errOut = "Permission denied";
            return false;
        };
        cb.readChunk = [&](char*, size_t, std::string&) -> int64_t {
            touchedAfterOpen = true;
            return 0;
        };
        cb.closeRemote = [&](std::string&) { return true; };

        uint64_t totalRead = 0;
        bool alreadyComplete = false;
        std::string err;
        Expect(!ExecuteSftpDownloadTransfer(dest, 100, false, running, cb, totalRead, alreadyComplete, err),
               "Download must fail when openRemote fails");
        Expect(!touchedAfterOpen, "readChunk must not be called when openRemote fails");
        Expect(ReadFileText(dest) == "ORIGINAL_DATA",
               "Existing local file must remain untouched when remote open fails");
    }

    // 2. Mid-transfer remote read error must leave existing local file intact and clean up staging file.
    {
        int step = 0;
        bool closed = false;
        SftpDownloadCallbacks cb{};
        cb.openRemote = [&](uint64_t, std::string&) { return true; };
        cb.readChunk = [&](char* buf, size_t, std::string& errOut) -> int64_t {
            if (step++ == 0) {
                std::memcpy(buf, "PARTIAL", 7);
                return 7;
            }
            errOut = "Connection reset";
            return -1;
        };
        cb.closeRemote = [&](std::string&) {
            closed = true;
            return true;
        };

        uint64_t totalRead = 0;
        bool alreadyComplete = false;
        std::string err;
        Expect(!ExecuteSftpDownloadTransfer(dest, 20, false, running, cb, totalRead, alreadyComplete, err),
               "Download must fail on mid-stream read error");
        Expect(closed, "Remote handle must be closed on read error");
        Expect(ReadFileText(dest) == "ORIGINAL_DATA",
               "Existing local file must remain untouched on mid-stream read failure");
    }

    // 3. Remote close failure must abort commit and preserve original local file.
    {
        int step = 0;
        SftpDownloadCallbacks cb{};
        cb.openRemote = [&](uint64_t, std::string&) { return true; };
        cb.readChunk = [&](char* buf, size_t, std::string&) -> int64_t {
            if (step++ == 0) {
                std::memcpy(buf, "NEW_BAD", 7);
                return 7;
            }
            return 0;
        };
        cb.closeRemote = [&](std::string& errOut) {
            errOut = "Delayed close failure";
            return false;
        };

        uint64_t totalRead = 0;
        bool alreadyComplete = false;
        std::string err;
        Expect(!ExecuteSftpDownloadTransfer(dest, 7, false, running, cb, totalRead, alreadyComplete, err),
               "Download must fail if remote close fails");
        Expect(ReadFileText(dest) == "ORIGINAL_DATA",
               "Existing local file must remain untouched when remote close fails");
    }

    // 4. Successful download atomically replaces existing local file with zero leftover staging files.
    {
        int step = 0;
        SftpDownloadCallbacks cb{};
        cb.openRemote = [&](uint64_t, std::string&) { return true; };
        cb.readChunk = [&](char* buf, size_t, std::string&) -> int64_t {
            if (step++ == 0) {
                std::memcpy(buf, "NEW_PAYLOAD", 11);
                return 11;
            }
            return 0;
        };
        cb.closeRemote = [&](std::string&) { return true; };

        uint64_t totalRead = 0;
        bool alreadyComplete = false;
        std::string err;
        Expect(ExecuteSftpDownloadTransfer(dest, 11, false, running, cb, totalRead, alreadyComplete, err),
               "Valid download must succeed: " + err);
        Expect(!alreadyComplete && totalRead == 11, "Total bytes read mismatch");
        Expect(ReadFileText(dest) == "NEW_PAYLOAD", "Successful download must atomically replace target file");

        // Ensure no .molessh.part.* files remain in directory
        for (const auto& entry : std::filesystem::directory_iterator(tmpDir)) {
            const std::string name = entry.path().filename().string();
            Expect(name.find(".molessh.part") == std::string::npos, "Staging file leaked: " + name);
        }
    }

    // 5. Resume mode preserves existing prefix when openRemote fails, and appends cleanly when openRemote succeeds.
    {
        const std::filesystem::path resumeFile = tmpDir / "resume.dat";
        WriteFileText(resumeFile, "PART1");
        uint64_t seenOffset = 0;
        int step = 0;
        SftpDownloadCallbacks cb{};
        cb.openRemote = [&](uint64_t offset, std::string&) {
            seenOffset = offset;
            return true;
        };
        cb.readChunk = [&](char* buf, size_t, std::string&) -> int64_t {
            if (step++ == 0) {
                std::memcpy(buf, "PART2", 5);
                return 5;
            }
            return 0;
        };
        cb.closeRemote = [&](std::string&) { return true; };

        uint64_t totalRead = 0;
        bool alreadyComplete = false;
        std::string err;
        Expect(ExecuteSftpDownloadTransfer(resumeFile, 10, true, running, cb, totalRead, alreadyComplete, err),
               "Resume download should succeed");
        Expect(seenOffset == 5, "Resume download must seek to existing file size 5");
        Expect(totalRead == 10, "Resume download totalRead should be 10");
        Expect(ReadFileText(resumeFile) == "PART1PART2", "Resume download payload mismatch");
    }

#if !defined(MOLESSH_OS_WINDOWS)
    // 6. Atomic replacement preserves existing restricted permissions (0600 -> stays 0600) and new files get 0600.
    {
        const std::filesystem::path restricted = tmpDir / "secret.dat";
        WriteFileText(restricted, "SECRET_V1");
        Expect(::chmod(restricted.c_str(), 0600) == 0, "chmod 0600 failed on test setup");

        int step = 0;
        SftpDownloadCallbacks cb{};
        cb.openRemote = [&](uint64_t, std::string&) { return true; };
        cb.readChunk = [&](char* buf, size_t, std::string&) -> int64_t {
            if (step++ == 0) {
                std::memcpy(buf, "SECRET_V2", 9);
                return 9;
            }
            return 0;
        };
        cb.closeRemote = [&](std::string&) { return true; };

        uint64_t totalRead = 0;
        bool alreadyComplete = false;
        std::string err;
        Expect(ExecuteSftpDownloadTransfer(restricted, 9, false, running, cb, totalRead, alreadyComplete, err),
               "Overwrite of 0600 file must succeed: " + err);
        struct stat st {};
        Expect(::stat(restricted.c_str(), &st) == 0, "stat failed after replacing secret.dat");
        Expect((st.st_mode & 0777) == 0600, "Atomic replace must preserve existing 0600 permissions");
        Expect(ReadFileText(restricted) == "SECRET_V2", "Replaced 0600 content mismatch");

        const std::filesystem::path freshFile = tmpDir / "new_safe.dat";
        step = 0;
        Expect(ExecuteSftpDownloadTransfer(freshFile, 9, false, running, cb, totalRead, alreadyComplete, err),
               "Download to new file must succeed: " + err);
        struct stat freshSt {};
        Expect(::stat(freshFile.c_str(), &freshSt) == 0, "stat failed on new_safe.dat");
        Expect((freshSt.st_mode & 0777) == 0600, "New downloaded file must use explicit safe 0600 permissions");
    }
#endif
}

void TestUploadErrorPropagation() {
    using molessh::ExecuteSftpUploadTransfer;
    using molessh::SftpUploadCallbacks;

    const std::atomic<bool> running{true};

    // 1. Local input stream badbit (simulated disk read I/O failure) must cause upload to return false.
    {
        std::istringstream iss("ABCD");
        iss.setstate(std::ios::badbit);  // Pre-existing I/O error state on input stream

        bool closed = false;
        std::string written;
        SftpUploadCallbacks cb{};
        cb.writeChunk = [&](const char* d, size_t len, std::string&) -> int64_t {
            written.append(d, len);
            return static_cast<int64_t>(len);
        };
        cb.closeRemote = [&](std::string&) {
            closed = true;
            return true;
        };

        uint64_t totalSent = 0;
        std::string err;
        Expect(!ExecuteSftpUploadTransfer(iss, 4, 0, running, cb, totalSent, err),
               "Upload MUST fail when local input stream has badbit/I/O error");
        Expect(closed, "Remote handle must still be closed when input stream has I/O error");
    }

    // 2. Custom mid-stream disk read failure (fails with badbit on second read after a full first chunk).
    {
        struct BadMidStreamBuf : std::streambuf {
            int calls{0};
            std::streamsize xsgetn(char* dst, std::streamsize n) override {
                if (calls++ == 0) {
                    std::memset(dst, 'C', static_cast<size_t>(n));
                    return n;
                }
                throw std::ios_base::failure("disk I/O failure");
            }
        } midBuf;
        std::istream midStream(&midBuf);
        midStream.exceptions(std::ios::goodbit);

        bool closed = false;
        size_t totalWritten = 0;
        SftpUploadCallbacks cb{};
        cb.writeChunk = [&](const char*, size_t len, std::string&) -> int64_t {
            totalWritten += len;
            return static_cast<int64_t>(len);
        };
        cb.closeRemote = [&](std::string&) {
            closed = true;
            return true;
        };

        uint64_t totalSent = 0;
        std::string err;
        Expect(!ExecuteSftpUploadTransfer(midStream, 131072, 0, running, cb, totalSent, err),
               "Upload MUST fail on mid-stream local I/O badbit");
        Expect(totalWritten == 65536, "First full chunk should have been written before failure");
        Expect(closed, "Remote handle must be closed after mid-stream input error");
    }

    // 3. Delayed remote close failure must fail upload instead of reporting success.
    {
        std::istringstream goodStream("UPLOAD_OK");
        std::string written;
        SftpUploadCallbacks cb{};
        cb.writeChunk = [&](const char* d, size_t len, std::string&) -> int64_t {
            written.append(d, len);
            return static_cast<int64_t>(len);
        };
        cb.closeRemote = [&](std::string& errOut) {
            errOut = "No space left on device on close";
            return false;
        };

        uint64_t totalSent = 0;
        std::string err;
        Expect(!ExecuteSftpUploadTransfer(goodStream, 9, 0, running, cb, totalSent, err),
               "Upload MUST fail when closeRemote reports failure");
        Expect(written == "UPLOAD_OK", "Payload write mismatch");
    }

    // 4. Clean upload with short writes succeeds and sends full payload.
    {
        std::istringstream goodStream("1234567890");
        std::string written;
        bool closed = false;
        SftpUploadCallbacks cb{};
        cb.writeChunk = [&](const char* d, size_t len, std::string&) -> int64_t {
            const size_t step = (std::min)(len, size_t{3});
            written.append(d, step);
            return static_cast<int64_t>(step);
        };
        cb.closeRemote = [&](std::string&) {
            closed = true;
            return true;
        };

        uint64_t totalSent = 0;
        std::string err;
        Expect(ExecuteSftpUploadTransfer(goodStream, 10, 0, running, cb, totalSent, err),
               "Clean upload with short writes must succeed: " + err);
        Expect(closed && totalSent == 10 && written == "1234567890", "Clean upload result mismatch");
    }
}

void TestUnicodeFilenames(const std::filesystem::path& tmpDir) {
    using molessh::ExecuteSftpDownloadTransfer;
    using molessh::PathFromUtf8;
    using molessh::PathToUtf8;
    using molessh::ResolveSafeLocalChildPath;
    using molessh::SftpDownloadCallbacks;
    using molessh::Utf8ToWide;
    using molessh::WideToUtf8;

    const std::string utf8Name = "\xE6\xB5\x8B\xE8\xAF\x95\xE6\x96\x87\xE6\xA1\xA3_\xCE\xB1\xCE\xB2.dat";
    std::wstring wide;
    std::string back;
    Expect(Utf8ToWide(utf8Name, wide) && !wide.empty(), "Utf8ToWide must convert valid UTF-8");
    Expect(WideToUtf8(wide, back) && back == utf8Name, "WideToUtf8 must round-trip UTF-8");

    const std::filesystem::path p = PathFromUtf8(utf8Name);
    Expect(PathToUtf8(p) == utf8Name, "PathFromUtf8/PathToUtf8 must round-trip UTF-8 filename");

    std::filesystem::path childPath;
    Expect(ResolveSafeLocalChildPath(tmpDir, utf8Name, childPath),
           "ResolveSafeLocalChildPath should accept UTF-8 child name");
    Expect(PathToUtf8(childPath.filename()) == utf8Name, "Resolved UTF-8 filename mismatch");

    const std::atomic<bool> running{true};
    int step = 0;
    SftpDownloadCallbacks cb{};
    cb.openRemote = [&](uint64_t, std::string&) { return true; };
    cb.readChunk = [&](char* buf, size_t, std::string&) -> int64_t {
        if (step++ == 0) {
            std::memcpy(buf, "UNICODE_OK!", 11);
            return 11;
        }
        return 0;
    };
    cb.closeRemote = [&](std::string&) { return true; };

    uint64_t totalRead = 0;
    bool alreadyComplete = false;
    std::string err;
    Expect(ExecuteSftpDownloadTransfer(childPath, 11, false, running, cb, totalRead, alreadyComplete, err),
           "ExecuteSftpDownloadTransfer must succeed for UTF-8 target path: " + err);
    Expect(totalRead == 11 && std::filesystem::exists(childPath), "UTF-8 downloaded file missing");

    // Verify UTF-8 error message formatting does not go through lossy narrow .string() when replace fails.
    {
        const std::filesystem::path dirDest = tmpDir / PathFromUtf8("\xE7\x9B\xAE\xE5\xBD\x95_" + utf8Name);
        std::error_code dirEc;
        std::filesystem::create_directories(dirDest, dirEc);
        {
            std::ofstream keep(dirDest / "keep.txt", std::ios::binary);
            keep << "k";
        }
        SftpDownloadCallbacks openOkCb{};
        openOkCb.openRemote = [&](uint64_t, std::string&) { return true; };
        openOkCb.readChunk = [&](char*, size_t, std::string&) -> int64_t { return 0; };
        openOkCb.closeRemote = [&](std::string&) { return true; };
        std::string replaceErr;
        Expect(!ExecuteSftpDownloadTransfer(dirDest, 0, false, running, openOkCb, totalRead, alreadyComplete,
                                            replaceErr),
               "Replacing a non-empty directory must fail");
        Expect(replaceErr.find(utf8Name) != std::string::npos,
               "UTF-8 filename must be preserved in download error diagnostic: " + replaceErr);
    }

    // Verify WriteConsoleUtf8 passes through exact UTF-8 bytes when stdout is redirected (non-Windows/pipe).
    molessh::WriteConsoleUtf8(false, "");
#if !defined(MOLESSH_OS_WINDOWS)
    {
        std::ostringstream captured;
        std::streambuf* origBuf = std::cout.rdbuf(captured.rdbuf());
        molessh::WriteConsoleUtf8(false, utf8Name + "\n");
        std::cout.rdbuf(origBuf);
        Expect(captured.str() == utf8Name + "\n", "WriteConsoleUtf8 must preserve UTF-8 bytes on redirected stdout");
    }
#endif
}

void TestUnicodePasswordAndKeyLoading(const std::filesystem::path& tmpDir) {
    using molessh::LoadUtf8KeyPairMemory;
    using molessh::PathFromUtf8;
    using molessh::PathToUtf8;
    using molessh::TerminalGuard;

    // 1. UTF-8 password byte ingestion (ASCII + 3-byte Chinese + 4-byte emoji) & code-point backspace.
    {
        std::string pwd;
        bool echoStar = false;
        Expect(!TerminalGuard::AppendPasswordUtf8Byte(pwd, 0x00, echoStar) && !echoStar,
               "Control byte 0x00 must be rejected");
        Expect(!TerminalGuard::AppendPasswordUtf8Byte(pwd, 0x1F, echoStar) && !echoStar,
               "Control byte 0x1F must be rejected");
        Expect(!TerminalGuard::AppendPasswordUtf8Byte(pwd, 0x7F, echoStar) && !echoStar,
               "DEL byte 0x7F must be rejected");
        Expect(pwd.empty(), "Rejected control bytes must not modify password");

        const std::string sample = "a\xE5\xAF\x86\xE7\xA0\x81!\xF0\x9F\x94\x91";  // "a密码!🔑" (5 code points)
        int starCount = 0;
        for (unsigned char b : sample) {
            Expect(TerminalGuard::AppendPasswordUtf8Byte(pwd, b, echoStar),
                   "Valid UTF-8 password byte should be accepted");
            if (echoStar) {
                ++starCount;
            }
        }
        Expect(pwd == sample, "UTF-8 password content mismatch");
        Expect(starCount == 5, "Must echo one '*' per Unicode code point, got " + std::to_string(starCount));

        Expect(TerminalGuard::PopLastUtf8Char(pwd) && pwd == "a\xE5\xAF\x86\xE7\xA0\x81!",
               "PopLastUtf8Char must remove 4-byte emoji in one step");
        Expect(TerminalGuard::PopLastUtf8Char(pwd) && pwd == "a\xE5\xAF\x86\xE7\xA0\x81",
               "PopLastUtf8Char must remove '!' in one step");
        Expect(TerminalGuard::PopLastUtf8Char(pwd) && pwd == "a\xE5\xAF\x86",
               "PopLastUtf8Char must remove 3-byte Chinese char in one step");
        Expect(TerminalGuard::PopLastUtf8Char(pwd) && pwd == "a",
               "PopLastUtf8Char must remove second Chinese char in one step");
        Expect(TerminalGuard::PopLastUtf8Char(pwd) && pwd.empty(),
               "PopLastUtf8Char must remove ASCII char in one step");
        Expect(!TerminalGuard::PopLastUtf8Char(pwd), "PopLastUtf8Char on empty string must return false");
    }

    // 2. UTF-16 backspace with BMP Chinese char + surrogate pair.
    {
        std::wstring wpwd;
        wpwd.push_back(L'x');
        wpwd.push_back(static_cast<wchar_t>(0x5BC6));  // '密'
        wpwd.push_back(static_cast<wchar_t>(0xD83D));  // High surrogate for '🔑'
        wpwd.push_back(static_cast<wchar_t>(0xDD11));  // Low surrogate for '🔑'

        Expect(TerminalGuard::PopLastUtf16Char(wpwd) && wpwd.size() == 2,
               "PopLastUtf16Char must remove full surrogate pair in one backspace");
        Expect(TerminalGuard::PopLastUtf16Char(wpwd) && wpwd.size() == 1 && wpwd[0] == L'x',
               "PopLastUtf16Char must remove BMP char cleanly");
        Expect(TerminalGuard::PopLastUtf16Char(wpwd) && wpwd.empty(),
               "PopLastUtf16Char must remove final ASCII char");
        Expect(!TerminalGuard::PopLastUtf16Char(wpwd), "PopLastUtf16Char on empty wstring must return false");
    }

    // 3. Loading private/public keys from a UTF-8 directory for in-memory libssh2 auth.
    {
        const std::filesystem::path utf8KeyDir = tmpDir / PathFromUtf8("\xE7\x94\xA8\xE6\x88\xB7_\xE5\xAF\x86\xE9\x92\xA5");
        std::error_code ec;
        std::filesystem::create_directories(utf8KeyDir, ec);
        Expect(!ec, "Failed to create UTF-8 key directory: " + ec.message());

        const std::filesystem::path privFile = utf8KeyDir / "id_test";
        const std::filesystem::path pubFile = utf8KeyDir / "id_test.pub";
        {
            std::ofstream ofs(privFile, std::ios::binary);
            ofs << "PRIVATE-KEY-DATA";
        }
        {
            std::ofstream ofs(pubFile, std::ios::binary);
            ofs << "ssh-ed25519 AAAA_PUBLIC";
        }

        std::string privData;
        std::string pubData;
        Expect(LoadUtf8KeyPairMemory(PathToUtf8(privFile), privData, pubData),
               "LoadUtf8KeyPairMemory must read keypair from UTF-8 path");
        Expect(privData == "PRIVATE-KEY-DATA", "Private key content mismatch");
        Expect(pubData == "ssh-ed25519 AAAA_PUBLIC", "Public key content mismatch");

        const std::filesystem::path privOnlyFile = utf8KeyDir / "id_privonly";
        {
            std::ofstream ofs(privOnlyFile, std::ios::binary);
            ofs << "PRIV-ONLY";
        }
        Expect(LoadUtf8KeyPairMemory(PathToUtf8(privOnlyFile), privData, pubData),
               "LoadUtf8KeyPairMemory must succeed even when optional .pub is absent");
        Expect(privData == "PRIV-ONLY" && pubData.empty(),
               "Missing .pub should leave public key buffer empty for derivation");

        Expect(!LoadUtf8KeyPairMemory(PathToUtf8(utf8KeyDir / "missing_key"), privData, pubData),
               "Non-existent UTF-8 key path must return false");
    }
}

}  // namespace

static int run_existing_test() {
    const auto uniqueSuffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const std::filesystem::path tmpDir =
        std::filesystem::temp_directory_path() / ("molessh_sftp_test_" + uniqueSuffix);
    std::error_code ec;
    std::filesystem::create_directories(tmpDir, ec);

    TestParseScpTarget();
    TestPlanScpTransfer();
    TestPathSafetyAndNormalization();
    TestTokenizeSftpCommand();
    TestDownloadAtomicityAndRemoteFirst(tmpDir);
    TestUploadErrorPropagation();
    TestUnicodeFilenames(tmpDir);
    TestUnicodePasswordAndKeyLoading(tmpDir);

    std::filesystem::remove_all(tmpDir, ec);

    if (g_failures != 0) {
        std::cerr << "[sftp_scp_test] " << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "[sftp_scp_test] All assertions passed.\n";
    return 0;
}

TEST_CASE("sftp_scp_test", "[regression]") {
    REQUIRE(run_existing_test() == 0);
}
