#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "molessh/common.hpp"

#if defined(MOLESSH_OS_WINDOWS)
#include <windows.h>
#else
#include <sys/types.h>
#include <unistd.h>
#endif

namespace molessh {

enum class ZmodemState {
    kIdle,
    kWaitingForUploadPath,
    kReceivingFile,  // Remote sz -> local rz
    kSendingFile     // Remote rz -> local sz
};

class ZmodemHandler {
public:
    using DataWriter = std::function<void(const uint8_t* data, size_t length)>;
    using RawModeHandler = std::function<void(bool enableRaw)>;

    ZmodemHandler();
    ~ZmodemHandler();

    // Snoops incoming data from remote stream.
    // Safe overload: appends pass-through terminal bytes into outPassThrough without overflow risk.
    // Returns true if data was completely consumed by ZMODEM session or post-transfer filter.
    bool processIncoming(const uint8_t* data, size_t length, std::vector<uint8_t>& outPassThrough,
                         DataWriter sendToRemote);

    // Legacy overloads retained for existing callers/tests (bounds-safe; excess deferred safely).
    bool processIncoming(uint8_t* data, size_t& length, DataWriter sendToRemote);
    bool processIncoming(const uint8_t* data, size_t length, DataWriter sendToRemote);

    // Enter the post-transfer residue drain window (used on session finish and unit tests).
    void enterPostTransferDrain(bool aborted = false);

    // Actively flush held bytes from the post-transfer drain buffer once the hold/drain
    // timeout elapses, or unconditionally on EOF/stream close (force = true).
    bool flushPendingOutput(std::vector<uint8_t>& outPassThrough, bool force = false);

    // Processes outgoing data from local stdin.
    // Returns true if consumed by ZMODEM session, false if it should be passed to remote stream.
    bool processOutgoing(const uint8_t* data, size_t length, DataWriter sendToRemote);

    [[nodiscard]] bool isZmodemActive() const noexcept;

    // Optional handler to temporarily toggle terminal raw mode (for upload path prompt)
    void setRawModeHandler(RawModeHandler handler) { m_rawModeHandler = std::move(handler); }

    // Configure local directory where remote sz downloads are saved (empty = current working directory)
    void setDownloadDir(const std::string& dir);
    [[nodiscard]] std::string effectiveDownloadDir() const;
    [[nodiscard]] const std::vector<std::string>& lastTransferredFiles() const noexcept {
        return m_lastTransferredFiles;
    }

    // Path normalization / filename extraction helpers (exposed for unit testing)
    [[nodiscard]] static std::string NormalizeUploadInputPath(std::string_view rawInput);
    [[nodiscard]] static std::string SanitizeDownloadFilename(std::string_view rawName);
    static void ExtractZfileFilenames(std::vector<uint8_t>& buffer, std::vector<std::string>& outNames);
    static void AppendUtf8EchoByte(std::string& pendingUtf8, uint8_t byte, std::string& outReadyUtf8);
    static bool PopLastUtf8Char(std::string& utf8) noexcept;

    // Abort active transfer if any
    void abortTransfer(DataWriter sendToRemote);

private:
    bool detectZmodemHeader(const uint8_t* data, size_t length, bool& isRemoteSz,
                           std::vector<uint8_t>& triggerChunk, size_t& prefixLen);
    bool startPipeSession(bool isRemoteSz, const std::vector<uint8_t>& initialData,
                          DataWriter sendToRemote, const std::string& uploadFile = "");
    void stopPipeSession(bool aborted = false);
    void checkChildExit();
    void filterZmodemResidue(const uint8_t* data, size_t length, std::vector<uint8_t>& outClean);
    [[nodiscard]] std::string resolveDownloadDirForStart(std::string* warnOut = nullptr) const;
    void sniffZfileFromIncoming(const uint8_t* data, size_t length);

    static bool CheckExecutableInPath(const std::string& name);

    mutable std::recursive_mutex m_mutex;
    ZmodemState m_state{ZmodemState::kIdle};
    DataWriter m_sendToRemote;
    std::chrono::steady_clock::time_point m_lastFinishTime{};
    std::chrono::steady_clock::time_point m_drainHoldStart{};
    bool m_residueActive{false};
    enum class PostZfinPhase {
        kNone = 0,
        kExpectCr = 1,
        kExpectLf = 2,
        kExpectXon = 3,
        kExpectOverAndOut = 4
    };
    PostZfinPhase m_postZfinPhase{PostZfinPhase::kNone};
    std::vector<uint8_t> m_drainBuffer;
    std::vector<uint8_t> m_pendingPassthrough;
    std::vector<uint8_t> m_snoopBuffer;
    std::string m_uploadPathBuffer;
    std::string m_uploadEchoUtf8Pending;
    bool m_localUploadEchoEnabled{false};
    std::vector<uint8_t> m_pendingTriggerChunk;
    RawModeHandler m_rawModeHandler;
    std::string m_downloadDir;
    bool m_activeIsDownload{false};
    std::string m_activeDownloadDir;
    std::string m_activeUploadPath;
    std::vector<uint8_t> m_zfileParseBuf;
    std::vector<std::string> m_downloadedFiles;
    std::vector<std::string> m_lastTransferredFiles;

#if defined(MOLESSH_OS_WINDOWS)
    HANDLE m_childProcess{NULL};
    HANDLE m_pipeToChildWrite{NULL};
    HANDLE m_pipeFromChildRead{NULL};
#else
    pid_t m_childPid{-1};
    int m_pipeToChildWrite{-1};
    int m_pipeFromChildRead{-1};
#endif

    std::thread m_readerThread;
    std::atomic<bool> m_readerRunning{false};
};

}  // namespace molessh
