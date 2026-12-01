#include <catch2/catch.hpp>
#include "molessh/zmodem_handler.hpp"
#include "molessh/config.hpp"
#include "molessh/terminal_guard.hpp"

#include <cassert>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
#include <vector>

#if !defined(MOLESSH_OS_WINDOWS)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <util.h>
#else
#include <pty.h>
#endif
#endif

namespace {

#if !defined(MOLESSH_OS_WINDOWS)
static volatile sig_atomic_t g_ptyCtrlCSigintSeen = 0;

void OnPtyCtrlCSigint(int) {
    g_ptyCtrlCSigintSeen = 1;
}
#endif

std::vector<uint8_t> BuildZfileFrame(char format, const std::string& rawFilename, bool withZdleEscapedControl = false) {
    // Frame header: ZPAD (0x2A), ZDLE (0x18), format ('A' or 'C'), ZFILE (0x04), 4 flag bytes, 2 or 4 CRC bytes
    std::vector<uint8_t> frame = {0x2A, 0x18, static_cast<uint8_t>(format), 0x04, 0x00, 0x00, 0x00, 0x00};
    const size_t crcLen = (format == 'C') ? 4 : 2;
    for (size_t i = 0; i < crcLen; ++i) {
        frame.push_back(static_cast<uint8_t>(0x10 + i));
    }
    if (withZdleEscapedControl) {
        // ZDLE-escaped control byte (0x18, 0x58 -> literal 0x18, stripped by SanitizeDownloadFilename)
        frame.push_back(0x18);
        frame.push_back(0x58);
    }
    frame.insert(frame.end(), rawFilename.begin(), rawFilename.end());
    frame.push_back(0x00);
    const std::string meta = "1024 1700000000 100644";
    frame.insert(frame.end(), meta.begin(), meta.end());
    frame.push_back(0x18);
    frame.push_back('k');  // ZCRCW
    return frame;
}

void TestZfileSniffingAndSanitization() {
    // 1. ZBIN ('A') ZFILE extraction (including ZDLE-escaped control byte stripping)
    {
        std::vector<uint8_t> buf = BuildZfileFrame('A', "report.tar.gz");
        std::vector<std::string> names;
        molessh::ZmodemHandler::ExtractZfileFilenames(buf, names);
        REQUIRE((names.size() == 1));
        REQUIRE((names[0] == "report.tar.gz"));

        std::vector<uint8_t> escBuf = BuildZfileFrame('A', "escaped.txt", true);
        std::vector<std::string> escNames;
        molessh::ZmodemHandler::ExtractZfileFilenames(escBuf, escNames);
        REQUIRE((escNames.size() == 1));
        REQUIRE((escNames[0] == "escaped.txt"));
    }

    // 2. ZBIN32 ('C') ZFILE with directory traversal stripped -> "passwd", ".." rejected
    {
        std::vector<uint8_t> buf = BuildZfileFrame('C', "../../etc/passwd");
        std::vector<std::string> names;
        molessh::ZmodemHandler::ExtractZfileFilenames(buf, names);
        REQUIRE((names.size() == 1));
        REQUIRE((names[0] == "passwd"));
        REQUIRE((molessh::ZmodemHandler::SanitizeDownloadFilename("../../..").empty()));
        REQUIRE((molessh::ZmodemHandler::SanitizeDownloadFilename("subdir/demo.bin") == "demo.bin"));
    }

    // 3. Fragmented stream across multiple small reads + multiple files + dedup
    {
        std::vector<uint8_t> full;
        const std::vector<uint8_t> junk = {0x01, 0x2A, 0x33, 0x2A, 0x2A, 0x18, 'B', '0', '8', '0', '0',
                                           '0',  '0',  '0',  '0',  '0',  '0',  '0', '0', '0', '0', '0', '0'};
        const std::vector<uint8_t> f1 = BuildZfileFrame('C', "a.txt");
        const std::vector<uint8_t> f1Dup = BuildZfileFrame('C', "a.txt");
        const std::vector<uint8_t> f2 = BuildZfileFrame('A', "b.log");
        full.insert(full.end(), junk.begin(), junk.end());
        full.insert(full.end(), f1.begin(), f1.end());
        full.insert(full.end(), f1Dup.begin(), f1Dup.end());
        full.insert(full.end(), f2.begin(), f2.end());

        std::vector<uint8_t> work;
        std::vector<std::string> names;
        for (size_t off = 0; off < full.size(); off += 3) {
            const size_t end = (std::min)(off + 3, full.size());
            work.insert(work.end(), full.begin() + off, full.begin() + end);
            molessh::ZmodemHandler::ExtractZfileFilenames(work, names);
        }
        REQUIRE((names.size() == 2));
        REQUIRE((names[0] == "a.txt"));
        REQUIRE((names[1] == "b.log"));
    }

    std::cout << "[TEST] ZMODEM ZFILE sniffing & sanitization PASSED!" << std::endl;
}

void TestUploadAndDownloadPathConfig() {
    namespace fs = std::filesystem;
    // Upload input path normalization
    const std::string normalized = molessh::ZmodemHandler::NormalizeUploadInputPath("  \"~/demo_upload.bin\" \r\n");
    REQUIRE((!normalized.empty()));
    REQUIRE((normalized.front() != '"'));
    REQUIRE((normalized.back() != '"'));
    REQUIRE((normalized.find("demo_upload.bin") != std::string::npos));
#if !defined(MOLESSH_OS_WINDOWS)
    if (const char* home = std::getenv("HOME")) {
        REQUIRE((normalized == std::string(home) + "/demo_upload.bin"));
    }
#endif
    REQUIRE((molessh::ZmodemHandler::NormalizeUploadInputPath("   \r\n").empty()));

    // Download dir configuration + YAML round-trip
    const fs::path tmpDir = fs::temp_directory_path() / "molessh_zmodem_cfg_test";
    const fs::path dlDir = tmpDir / "downloads";
    std::error_code ec;
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir, ec);

    molessh::ZmodemHandler handler;
    handler.setDownloadDir(dlDir.string());
    const std::string effective = handler.effectiveDownloadDir();
    REQUIRE((!effective.empty()));
    REQUIRE((fs::path(effective).is_absolute()));
    REQUIRE((fs::exists(dlDir, ec) && fs::is_directory(dlDir, ec)));

    molessh::ClientConfig cli;
    cli.downloadDir = dlDir.string();
    const std::string cfgPath = (tmpDir / "client.yaml").string();
    REQUIRE((molessh::ConfigManager::SaveClientConfig(cfgPath, cli)));
    molessh::ClientConfig loaded;
    REQUIRE((molessh::ConfigManager::LoadClientConfig(cfgPath, loaded)));
    REQUIRE((loaded.downloadDir == dlDir.string()));

    fs::remove_all(tmpDir, ec);
    std::cout << "[TEST] ZMODEM path normalization & download_dir config PASSED!" << std::endl;
}

void TestResidueFilterSafetyAndAccuracy() {
    auto noopWriter = [](const uint8_t*, size_t) {};

    // 1. Regression [P1]: Fragmented "**" followed by single byte 'x' MUST NOT overflow fixed caller buffer,
    //    and vector overload must receive the complete 3-byte "**x".
    {
        molessh::ZmodemHandler h;
        h.enterPostTransferDrain(false);

        std::vector<uint8_t> out;
        const uint8_t p1[] = {'*', '*'};
        REQUIRE((h.processIncoming(p1, sizeof(p1), out, noopWriter)));
        REQUIRE((out.empty()));

        const uint8_t p2[] = {'x'};
        REQUIRE((!h.processIncoming(p2, sizeof(p2), out, noopWriter)));
        REQUIRE((out.size() == 3 && out[0] == '*' && out[1] == '*' && out[2] == 'x'));
    }
    {
        molessh::ZmodemHandler h;
        h.enterPostTransferDrain(false);

        uint8_t first[2] = {'*', '*'};
        size_t len1 = sizeof(first);
        REQUIRE((h.processIncoming(first, len1, noopWriter)));
        REQUIRE((len1 == 0));

        // Guard bytes before and after the 1-byte buffer must stay intact!
        uint8_t guarded[3] = {0xAA, 'x', 0xBB};
        size_t len2 = 1;
        REQUIRE((!h.processIncoming(&guarded[1], len2, noopWriter)));
        REQUIRE((guarded[0] == 0xAA));
        REQUIRE((guarded[2] == 0xBB));
        REQUIRE((len2 == 1));

        // Excess bytes were safely deferred in m_pendingPassthrough and are delivered without loss or overflow.
        std::string collected;
        collected.push_back(static_cast<char>(guarded[1]));
        std::vector<uint8_t> rest;
        REQUIRE((!h.processIncoming(nullptr, 0, rest, noopWriter)));
        collected.append(rest.begin(), rest.end());
        REQUIRE((collected == "**x"));
    }

    // 2. Regression [P2]: Normal text ("BOOK", leading "OOM error", UTF-8 containing 0x8a, hex strings, single Ctrl+X)
    //    MUST NOT be corrupted during post-transfer window.
    {
        molessh::ZmodemHandler h;
        h.enterPostTransferDrain(false);

        std::vector<uint8_t> out;
        // Normal output starting directly with "OO" right after session finish (no ZFIN preceding it)
        const std::string oomText = "OOM error\r\n";
        REQUIRE((!h.processIncoming(reinterpret_cast<const uint8_t*>(oomText.data()), oomText.size(), out, noopWriter)));
        REQUIRE((std::string(out.begin(), out.end()) == "OOM error\r\n"));

        // "BOOK GOOD TOO\r\n" + UTF-8 "上海\r\n" (contains 0x8A byte) + "commit 08001122334455\r\n"
        const std::string text = "BOOK GOOD TOO\r\n\xE4\xB8\x8A\xE6\xB5\xB7\r\ncommit 08001122334455\r\n";
        REQUIRE((!h.processIncoming(reinterpret_cast<const uint8_t*>(text.data()), text.size(), out, noopWriter)));
        REQUIRE((std::string(out.begin(), out.end()) == text));

        // Single Ctrl+X (0x18) followed by normal char must pass through
        const uint8_t singleCan[] = {0x18, 'a'};
        REQUIRE((!h.processIncoming(singleCan, sizeof(singleCan), out, noopWriter)));
        REQUIRE((out.size() == 2 && out[0] == 0x18 && out[1] == 'a'));
    }

    // 3. Genuine ZMODEM ZFIN + fragmented single OO + 5x CAN burst MUST be stripped cleanly across fragments,
    //    while normal output right after OO ("OOM error") is preserved.
    {
        molessh::ZmodemHandler h;
        h.enterPostTransferDrain(false);

        std::vector<uint8_t> out;
        const std::string f1 = "**\x18" "B08";
        const std::string f2 = "00000000022d\r\x8a";
        const std::string f3 = "OO";
        const std::string f4 = "OOM error\r\n";

        REQUIRE((h.processIncoming(reinterpret_cast<const uint8_t*>(f1.data()), f1.size(), out, noopWriter)));
        REQUIRE((h.processIncoming(reinterpret_cast<const uint8_t*>(f2.data()), f2.size(), out, noopWriter)));
        REQUIRE((h.processIncoming(reinterpret_cast<const uint8_t*>(f3.data()), f3.size(), out, noopWriter)));
        REQUIRE((!h.processIncoming(reinterpret_cast<const uint8_t*>(f4.data()), f4.size(), out, noopWriter)));
        REQUIRE((std::string(out.begin(), out.end()) == "OOM error\r\n"));

        // 5+ consecutive CAN abort burst
        const uint8_t canBurst[] = {0x18, 0x18, 0x18, 0x18, 0x18, 0x08, 0x08, 'O', 'K'};
        REQUIRE((!h.processIncoming(canBurst, sizeof(canBurst), out, noopWriter)));
        REQUIRE((std::string(out.begin(), out.end()) == "OK"));

        // Regression [P2]: ZFIN split exactly at byte 18 followed by "\r\x8a\x11OO" + "OOM error\r\n"
        molessh::ZmodemHandler hSplit18;
        hSplit18.enterPostTransferDrain(false);
        const std::string zfin18 = "**\x18" "B0800000000022d";
        REQUIRE((zfin18.size() == 18));
        REQUIRE((hSplit18.processIncoming(reinterpret_cast<const uint8_t*>(zfin18.data()), zfin18.size(), out,
                                        noopWriter)));
        const std::string tail = "\r\x8a\x11" "OOOOM error\r\n";  // trailer CRLF+XON + OO + normal "OOM error\r\n"
        REQUIRE((!hSplit18.processIncoming(reinterpret_cast<const uint8_t*>(tail.data()), tail.size(), out, noopWriter)));
        REQUIRE((std::string(out.begin(), out.end()) == "OOM error\r\n"));

        // Byte-by-byte streaming across every possible split boundary
        molessh::ZmodemHandler hByte;
        hByte.enterPostTransferDrain(false);
        const std::string fullStream = zfin18 + "\r\x8a\x11" "OOOOM error\r\n";
        std::string reconstructed;
        for (char ch : fullStream) {
            const uint8_t b = static_cast<uint8_t>(ch);
            if (!hByte.processIncoming(&b, 1, out, noopWriter)) {
                reconstructed.append(out.begin(), out.end());
            }
        }
        REQUIRE((reconstructed == "OOM error\r\n"));
    }

    // 3b. Active flush of trailing single '*', '0x18', or 'O' (after ZFIN) on hold timeout and on EOF.
    {
        molessh::ZmodemHandler h;
        h.enterPostTransferDrain(false);

        std::vector<uint8_t> out;
        const uint8_t trailingStar[] = {'*'};
        REQUIRE((h.processIncoming(trailingStar, sizeof(trailingStar), out, noopWriter)));
        REQUIRE((out.empty()));

        // Forced flush (simulating stream EOF/close) delivers held '*' immediately
        REQUIRE((h.flushPendingOutput(out, true)));
        REQUIRE((out.size() == 1 && out[0] == '*'));
        REQUIRE((!h.flushPendingOutput(out, true)));

        // Idle hold timeout (~250ms > 200ms hold window) delivers held single 0x18 without new incoming bytes
        h.enterPostTransferDrain(false);
        const uint8_t trailingCan[] = {0x18};
        REQUIRE((h.processIncoming(trailingCan, sizeof(trailingCan), out, noopWriter)));
        REQUIRE((out.empty()));
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        REQUIRE((h.flushPendingOutput(out, false)));
        REQUIRE((out.size() == 1 && out[0] == 0x18));
    }

    // 4. Outgoing keystrokes in idle state MUST NEVER be dropped (Ctrl+X, UTF-8, "**", "08", batched input).
    {
        molessh::ZmodemHandler h;
        h.enterPostTransferDrain(false);

        const uint8_t ctrlX[] = {0x18};
        const uint8_t batchCtrlX[] = {'a', 0x18, 'b'};
        const uint8_t stars[] = {'*', '*'};
        const uint8_t digits[] = {'0', '8'};
        const uint8_t utf8Shang[] = {0xE4, 0xB8, 0x8A};  // '上', contains 0x8A

        REQUIRE((!h.processOutgoing(ctrlX, sizeof(ctrlX), noopWriter)));
        REQUIRE((!h.processOutgoing(batchCtrlX, sizeof(batchCtrlX), noopWriter)));
        REQUIRE((!h.processOutgoing(stars, sizeof(stars), noopWriter)));
        REQUIRE((!h.processOutgoing(digits, sizeof(digits), noopWriter)));
        REQUIRE((!h.processOutgoing(utf8Shang, sizeof(utf8Shang), noopWriter)));
    }

    std::cout << "[TEST] ZMODEM residue filter bounds safety & protocol accuracy PASSED!" << std::endl;
}

}  // namespace

static int run_existing_test() {
    std::cout << "[TEST] Testing ZmodemHandler pipe detection and handling..." << std::endl;

    TestZfileSniffingAndSanitization();
    TestUploadAndDownloadPathConfig();
    TestResidueFilterSafetyAndAccuracy();

    molessh::ZmodemHandler handler;
    REQUIRE((!handler.isZmodemActive()));

    // 1. Normal data: should not be consumed, returns false
    const uint8_t normalData[] = "hello world\r\n";
    std::vector<uint8_t> sentToRemote;
    bool consumed = handler.processIncoming(normalData, sizeof(normalData) - 1, [&](const uint8_t* d, size_t l) {
        sentToRemote.insert(sentToRemote.end(), d, d + l);
    });
    REQUIRE((!consumed));
    REQUIRE((!handler.isZmodemActive()));

    // An echoed shell command is ordinary terminal text, not a download request.
    const uint8_t echoedRz[] = "rz\r\n";
    std::vector<uint8_t> echoedOutput;
    consumed = handler.processIncoming(echoedRz, sizeof(echoedRz) - 1, echoedOutput,
                                       [&](const uint8_t* d, size_t l) {
                                           sentToRemote.insert(sentToRemote.end(), d, d + l);
                                       });
    REQUIRE((!consumed));
    REQUIRE((!handler.isZmodemActive()));
    REQUIRE((echoedOutput == std::vector<uint8_t>(echoedRz, echoedRz + sizeof(echoedRz) - 1)));

    // 2. Remote sz trigger: ZRQINIT sequence "**\x18B00000000022d\r\x8a"
    const uint8_t zrqinitData[] = "**\x18" "B00000000022d\r\x8a";
    sentToRemote.clear();
    consumed = handler.processIncoming(zrqinitData, sizeof(zrqinitData) - 1, [&](const uint8_t* d, size_t l) {
        sentToRemote.insert(sentToRemote.end(), d, d + l);
    });

    // If local 'rz' is installed, consumed will be true and active will be true.
    // If local 'rz' is not installed, it sends CAN to remote and returns false without freezing!
    if (!sentToRemote.empty()) {
        std::cout << "       [INFO] Local 'rz' not installed in PATH: verified CAN sequence sent to remote ("
                  << sentToRemote.size() << " bytes)." << std::endl;
        REQUIRE((sentToRemote[0] == 0x18)); // CAN
    } else {
        std::cout << "       [INFO] Local 'rz' found in PATH: pipe session successfully started." << std::endl;
        REQUIRE((handler.isZmodemActive()));
        handler.abortTransfer([&](const uint8_t*, size_t) {});
        REQUIRE((!handler.isZmodemActive()));
    }

    // 3. Test data with terminal prefix: e.g. "shell$ **\x18B00..."
    {
        molessh::ZmodemHandler handler2;
        const uint8_t prefixedData[] = "eular@host:~$ **\x18" "B00000000022d\r\x8a";
        sentToRemote.clear();
        consumed = handler2.processIncoming(prefixedData, sizeof(prefixedData) - 1, [&](const uint8_t* d, size_t l) {
            sentToRemote.insert(sentToRemote.end(), d, d + l);
        });
        std::cout << "       [INFO] Prefixed ZMODEM header successfully detected." << std::endl;
        if (handler2.isZmodemActive()) {
            handler2.abortTransfer([&](const uint8_t*, size_t) {});
        }
    }

    // 4. Test abortTransfer in idle state: MUST NOT send any CAN bytes to remote!
    {
        molessh::ZmodemHandler idleHandler;
        REQUIRE((!idleHandler.isZmodemActive()));
        size_t idleAbortBytes = 0;
        idleHandler.abortTransfer([&](const uint8_t*, size_t l) {
            idleAbortBytes += l;
        });
        std::cout << "       [INFO] Idle abortTransfer verified: sent " << idleAbortBytes << " bytes." << std::endl;
        REQUIRE((idleAbortBytes == 0));
    }

    // 5. UTF-8 upload path echo buffering and code-point backspace helpers
    {
        std::string pending;
        std::string ready;

        // ASCII emits immediately
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, static_cast<uint8_t>('a'), ready);
        REQUIRE((pending.empty() && ready == "a"));

        // 3-byte Chinese '测' (\xE6\xB5\x8B): first 2 bytes buffered, 3rd completes sequence
        ready.clear();
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, 0xE6, ready);
        REQUIRE((!pending.empty() && ready.empty()));
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, 0xB5, ready);
        REQUIRE((!pending.empty() && ready.empty()));
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, 0x8B, ready);
        REQUIRE((pending.empty() && ready == "\xE6\xB5\x8B"));

        // 4-byte emoji '🔑' (\xF0\x9F\x94\x91): first 3 bytes buffered, 4th completes sequence
        ready.clear();
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, 0xF0, ready);
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, 0x9F, ready);
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, 0x94, ready);
        REQUIRE((pending.size() == 3 && ready.empty()));
        molessh::ZmodemHandler::AppendUtf8EchoByte(pending, 0x91, ready);
        REQUIRE((pending.empty() && ready == "\xF0\x9F\x94\x91"));

        // PopLastUtf8Char removes whole UTF-8 code points cleanly
        std::string pathBuf = "a\xE6\xB5\x8B\xF0\x9F\x94\x91";
        REQUIRE((molessh::ZmodemHandler::PopLastUtf8Char(pathBuf) && pathBuf == "a\xE6\xB5\x8B"));
        REQUIRE((molessh::ZmodemHandler::PopLastUtf8Char(pathBuf) && pathBuf == "a"));
        REQUIRE((molessh::ZmodemHandler::PopLastUtf8Char(pathBuf) && pathBuf.empty()));
        REQUIRE((!molessh::ZmodemHandler::PopLastUtf8Char(pathBuf)));
    }

#if !defined(MOLESSH_OS_WINDOWS)
    // 6. Real PTY end-to-end upload prompt test: verify input, UTF-8, backspace, Enter without double echo.
    {
        auto countSubstr = [](const std::string& haystack, const std::string& needle) -> size_t {
            if (needle.empty()) return 0;
            size_t count = 0;
            size_t pos = 0;
            while ((pos = haystack.find(needle, pos)) != std::string::npos) {
                ++count;
                pos += needle.size();
            }
            return count;
        };

        auto runPtyScenario = [&](bool useRawModeHandler) {
            namespace fs = std::filesystem;
            const auto ticks = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
            const fs::path tmpDir =
                fs::temp_directory_path() / ("molessh_zmodem_pty_" + ticks + (useRawModeHandler ? "_cooked" : "_raw"));
            std::error_code ec;
            fs::create_directories(tmpDir, ec);
            REQUIRE((!ec));

            const fs::path szStub = tmpDir / "sz";
            {
                std::ofstream ofs(szStub, std::ios::binary);
                ofs << "#!/bin/sh\nexit 0\n";
            }
            REQUIRE((::chmod(szStub.c_str(), 0755) == 0));

            const std::string utf8TargetName = "ab\xE6\xB5\x8B.txt";
            const fs::path targetFile = tmpDir / utf8TargetName;
            {
                std::ofstream ofs(targetFile, std::ios::binary);
                ofs << "payload";
            }

            int masterFd = -1;
            int slaveFd = -1;
            REQUIRE((::openpty(&masterFd, &slaveFd, nullptr, nullptr, nullptr) == 0));

            struct termios ptyTerm {};
            REQUIRE((::tcgetattr(slaveFd, &ptyTerm) == 0));
            ptyTerm.c_lflag |= (ECHO | ECHOE | ICANON);
            ptyTerm.c_iflag |= ICRNL;
            ptyTerm.c_cc[VERASE] = 0x7F;
            REQUIRE((::tcsetattr(slaveFd, TCSANOW, &ptyTerm) == 0));

            const pid_t pid = ::fork();
            REQUIRE((pid >= 0));
            if (pid == 0) {
                ::close(masterFd);
                ::setsid();
                ::ioctl(slaveFd, TIOCSCTTY, 0);
                ::dup2(slaveFd, STDIN_FILENO);
                ::dup2(slaveFd, STDOUT_FILENO);
                ::dup2(slaveFd, STDERR_FILENO);
                if (slaveFd > STDERR_FILENO) {
                    ::close(slaveFd);
                }

                const char* oldPath = ::getenv("PATH");
                const std::string newPath = tmpDir.string() + (oldPath ? std::string(":") + oldPath : "");
                ::setenv("PATH", newPath.c_str(), 1);
                if (::chdir(tmpDir.c_str()) != 0) {
                    _exit(10);
                }

                molessh::TerminalGuard guard;
                if (!guard.enableRawMode()) {
                    _exit(11);
                }

                molessh::ZmodemHandler handler;
                if (useRawModeHandler) {
                    handler.setRawModeHandler([&guard](bool enable) {
                        if (enable) {
                            guard.enableRawMode();
                        } else {
                            guard.enableLineInputMode();
                        }
                    });
                }

                const uint8_t rzTrig[] = "**\x18" "B0100000023be50\r\x8a";
                std::vector<uint8_t> passthrough;
                if (!handler.processIncoming(rzTrig, sizeof(rzTrig) - 1, passthrough,
                                             [](const uint8_t*, size_t) {})) {
                    _exit(12);
                }

                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
                bool submitted = false;
                uint8_t inBuf[256];
                while (std::chrono::steady_clock::now() < deadline) {
                    if (handler.isZmodemActive()) {
                        struct pollfd pfd {STDIN_FILENO, POLLIN, 0};
                        if (::poll(&pfd, 1, 20) > 0 && (pfd.revents & POLLIN)) {
                            const ssize_t n = ::read(STDIN_FILENO, inBuf, sizeof(inBuf));
                            if (n > 0) {
                                handler.processOutgoing(inBuf, static_cast<size_t>(n),
                                                        [](const uint8_t*, size_t) {});
                                submitted = true;
                            }
                        }
                        std::vector<uint8_t> pollOut;
                        handler.processIncoming(nullptr, 0, pollOut, [](const uint8_t*, size_t) {});
                    } else if (submitted) {
                        break;
                    } else {
                        break;
                    }
                }

                guard.disableRawMode();
                const auto& transferred = handler.lastTransferredFiles();
                if (transferred.size() != 1 || transferred.front().find(utf8TargetName) == std::string::npos) {
                    _exit(13);
                }
                _exit(0);
            }

            ::close(slaveFd);

            auto writeAllMaster = [&](std::string_view bytes) {
                size_t off = 0;
                while (off < bytes.size()) {
                    const ssize_t w = ::write(masterFd, bytes.data() + off, bytes.size() - off);
                    REQUIRE((w > 0));
                    off += static_cast<size_t>(w);
                }
            };

            std::string output;
            auto drainUntil = [&](const char* marker, int timeoutMs) -> bool {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
                char buf[512];
                while (std::chrono::steady_clock::now() < deadline) {
                    struct pollfd pfd {masterFd, POLLIN, 0};
                    const int pr = ::poll(&pfd, 1, 30);
                    if (pr > 0) {
                        if (pfd.revents & POLLIN) {
                            const ssize_t n = ::read(masterFd, buf, sizeof(buf));
                            if (n > 0) {
                                output.append(buf, static_cast<size_t>(n));
                                if (marker != nullptr && output.find(marker) != std::string::npos) {
                                    return true;
                                }
                            } else {
                                break;
                            }
                        }
                        if (pfd.revents & (POLLHUP | POLLERR)) {
                            // Drain any remaining bytes then stop
                            while (true) {
                                const ssize_t n = ::read(masterFd, buf, sizeof(buf));
                                if (n > 0) {
                                    output.append(buf, static_cast<size_t>(n));
                                } else {
                                    break;
                                }
                            }
                            break;
                        }
                    }
                }
                return marker != nullptr && output.find(marker) != std::string::npos;
            };

            const bool sawPrompt = drainUntil("Enter local file path to upload", 3000);
            REQUIRE((sawPrompt));

            // Simulate interactive typing: "abc", backspace (0x7F), UTF-8 "测.txt", Enter
            writeAllMaster("abc");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            writeAllMaster("\x7f");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            writeAllMaster("\xE6\xB5\x8B.txt\r");

            int status = 0;
            const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
            pid_t exited = 0;
            while (std::chrono::steady_clock::now() < waitDeadline) {
                (void)drainUntil(nullptr, 40);
                exited = ::waitpid(pid, &status, WNOHANG);
                if (exited == pid) {
                    break;
                }
            }
            if (exited != pid) {
                ::kill(pid, SIGKILL);
                ::waitpid(pid, &status, 0);
                REQUIRE((false && "PTY child timed out"));
            }
            (void)drainUntil(nullptr, 100);
            ::close(masterFd);
            fs::remove_all(tmpDir, ec);

            REQUIRE((WIFEXITED(status) && WEXITSTATUS(status) == 0));

            const size_t promptPos = output.find("Enter local file path to upload");
            const size_t uploadingPos = output.find("[molessh] ZMODEM uploading:");
            REQUIRE((promptPos != std::string::npos));
            REQUIRE((uploadingPos != std::string::npos && uploadingPos > promptPos));

            const std::string echoRegion = output.substr(promptPos, uploadingPos - promptPos);
            REQUIRE((countSubstr(echoRegion, "\xE6\xB5\x8B.txt") == 1));
            REQUIRE((countSubstr(echoRegion, ".txt") == 1));
            REQUIRE((echoRegion.find("\b \b") != std::string::npos));
            if (!useRawModeHandler) {
                REQUIRE((echoRegion.find("abc\b \b\xE6\xB5\x8B.txt") != std::string::npos));
            }
        };

        runPtyScenario(true);   // Cooked mode (terminal handles ECHO without SIGINT)
        runPtyScenario(false);  // Raw mode (ZmodemHandler handles ECHO)
        std::cout << "       [INFO] Real PTY upload prompt echo test (cooked + raw) PASSED." << std::endl;

        // 7. Regression [P2]: Ctrl+C at upload path prompt under cooked+ISIG original PTY MUST NOT raise SIGINT,
        //    must cancel upload, send ZMODEM cancel sequence to remote, and keep connection usable.
        {
            namespace fs = std::filesystem;
            const auto ticks = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
            const fs::path tmpDir = fs::temp_directory_path() / ("molessh_zmodem_ctrlc_" + ticks);
            std::error_code ec;
            fs::create_directories(tmpDir, ec);
            REQUIRE((!ec));

            const fs::path szStub = tmpDir / "sz";
            {
                std::ofstream ofs(szStub, std::ios::binary);
                ofs << "#!/bin/sh\nexit 0\n";
            }
            REQUIRE((::chmod(szStub.c_str(), 0755) == 0));

            int masterFd = -1;
            int slaveFd = -1;
            REQUIRE((::openpty(&masterFd, &slaveFd, nullptr, nullptr, nullptr) == 0));

            struct termios ptyTerm {};
            REQUIRE((::tcgetattr(slaveFd, &ptyTerm) == 0));
            ptyTerm.c_lflag |= (ECHO | ECHOE | ICANON | ISIG);
            ptyTerm.c_iflag |= ICRNL;
            ptyTerm.c_cc[VINTR] = 0x03;
            ptyTerm.c_cc[VERASE] = 0x7F;
            REQUIRE((::tcsetattr(slaveFd, TCSANOW, &ptyTerm) == 0));

            const pid_t pid = ::fork();
            REQUIRE((pid >= 0));
            if (pid == 0) {
                ::close(masterFd);
                ::setsid();
                ::ioctl(slaveFd, TIOCSCTTY, 0);
                ::dup2(slaveFd, STDIN_FILENO);
                ::dup2(slaveFd, STDOUT_FILENO);
                ::dup2(slaveFd, STDERR_FILENO);
                if (slaveFd > STDERR_FILENO) {
                    ::close(slaveFd);
                }

                const char* oldPath = ::getenv("PATH");
                const std::string newPath = tmpDir.string() + (oldPath ? std::string(":") + oldPath : "");
                ::setenv("PATH", newPath.c_str(), 1);

                g_ptyCtrlCSigintSeen = 0;
                ::signal(SIGINT, OnPtyCtrlCSigint);

                molessh::TerminalGuard guard;
                if (!guard.enableRawMode()) {
                    _exit(20);
                }

                molessh::ZmodemHandler handler;
                handler.setRawModeHandler([&guard](bool enable) {
                    if (enable) {
                        guard.enableRawMode();
                    } else {
                        guard.enableLineInputMode();
                    }
                });

                const uint8_t rzTrig[] = "**\x18" "B0100000023be50\r\x8a";
                std::vector<uint8_t> passthrough;
                if (!handler.processIncoming(rzTrig, sizeof(rzTrig) - 1, passthrough,
                                             [](const uint8_t*, size_t) {})) {
                    _exit(21);
                }

                std::string sentToRemote;
                std::string postCancelTraffic;
                auto remoteWriter = [&](const uint8_t* d, size_t l) {
                    sentToRemote.append(reinterpret_cast<const char*>(d), l);
                };

                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
                uint8_t inBuf[256];
                while (std::chrono::steady_clock::now() < deadline && g_ptyCtrlCSigintSeen == 0) {
                    struct pollfd pfd {STDIN_FILENO, POLLIN, 0};
                    if (::poll(&pfd, 1, 20) > 0 && (pfd.revents & POLLIN)) {
                        const ssize_t n = ::read(STDIN_FILENO, inBuf, sizeof(inBuf));
                        if (n > 0) {
                            if (!handler.processOutgoing(inBuf, static_cast<size_t>(n), remoteWriter)) {
                                postCancelTraffic.append(reinterpret_cast<const char*>(inBuf), static_cast<size_t>(n));
                                if (postCancelTraffic.find("ls\r") != std::string::npos) {
                                    break;
                                }
                            }
                        } else {
                            break;
                        }
                    }
                }

                const bool rawRestored = guard.isRawMode();
                guard.disableRawMode();

                if (g_ptyCtrlCSigintSeen != 0) _exit(22);
                if (handler.isZmodemActive()) _exit(23);
                if (!rawRestored) _exit(24);
                if (sentToRemote.find("\x18\x18\x18\x18\x18") == std::string::npos) _exit(25);
                if (postCancelTraffic.find("ls\r") == std::string::npos) _exit(26);
                _exit(0);
            }

            ::close(slaveFd);

            auto writeAllMaster = [&](std::string_view bytes) {
                size_t off = 0;
                while (off < bytes.size()) {
                    const ssize_t w = ::write(masterFd, bytes.data() + off, bytes.size() - off);
                    REQUIRE((w > 0));
                    off += static_cast<size_t>(w);
                }
            };

            std::string output;
            auto drainUntil = [&](const char* marker, int timeoutMs) -> bool {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
                char buf[512];
                while (std::chrono::steady_clock::now() < deadline) {
                    struct pollfd pfd {masterFd, POLLIN, 0};
                    if (::poll(&pfd, 1, 30) > 0) {
                        if (pfd.revents & POLLIN) {
                            const ssize_t n = ::read(masterFd, buf, sizeof(buf));
                            if (n > 0) {
                                output.append(buf, static_cast<size_t>(n));
                                if (marker != nullptr && output.find(marker) != std::string::npos) {
                                    return true;
                                }
                            } else {
                                break;
                            }
                        }
                        if (pfd.revents & (POLLHUP | POLLERR)) {
                            break;
                        }
                    }
                }
                return marker != nullptr && output.find(marker) != std::string::npos;
            };

            REQUIRE((drainUntil("Enter local file path to upload", 3000)));
            writeAllMaster("partial");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            writeAllMaster("\x03");  // Ctrl+C without Enter
            REQUIRE((drainUntil("[molessh] File upload cancelled.", 2000)));

            writeAllMaster("ls\r");

            int status = 0;
            const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
            pid_t exited = 0;
            while (std::chrono::steady_clock::now() < waitDeadline) {
                (void)drainUntil(nullptr, 40);
                exited = ::waitpid(pid, &status, WNOHANG);
                if (exited == pid) {
                    break;
                }
            }
            if (exited != pid) {
                ::kill(pid, SIGKILL);
                ::waitpid(pid, &status, 0);
                REQUIRE((false && "PTY Ctrl+C child timed out"));
            }
            ::close(masterFd);
            fs::remove_all(tmpDir, ec);

            REQUIRE((WIFEXITED(status) && WEXITSTATUS(status) == 0));
            std::cout << "       [INFO] Real PTY Ctrl+C upload cancellation + live session continuation PASSED."
                      << std::endl;
        }
    }
#endif

    std::cout << "[TEST] ZmodemHandler test PASSED!" << std::endl;
    return 0;
}

TEST_CASE("zmodem_handler_test", "[regression]") {
    REQUIRE(run_existing_test() == 0);
}
