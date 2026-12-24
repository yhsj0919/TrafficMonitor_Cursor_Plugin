#include "CursorSqlite.h"

#include "CursorUsageCore.h"

#include "sqlite3.h"

#include <Windows.h>

#include <cstdio>
#include <vector>

namespace {

std::wstring ShortenSqliteError(const char* message) {
    if (message == nullptr || message[0] == '\0') {
        return L"sqlite error";
    }
    return Utf8ToWide(message);
}

std::string BuildSqliteUri(const std::wstring& dbPath, const char* query) {
    const std::string utf8Path = WideToUtf8(dbPath);
    if (utf8Path.empty()) {
        return {};
    }

    std::string uri = "file:";
    for (unsigned char ch : utf8Path) {
        if (ch == ' ' || ch == '#' || ch == '?' || ch == '%' || ch < 0x20 || ch >= 0x7f) {
            char hex[4];
            std::snprintf(hex, sizeof(hex), "%%%02X", ch);
            uri += hex;
        } else if (ch == '\\') {
            uri += '/';
        } else {
            uri.push_back(static_cast<char>(ch));
        }
    }
    uri += query;
    return uri;
}

bool CopyIfExists(const std::wstring& source, const std::wstring& destination) {
    const DWORD attributes = GetFileAttributesW(source.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return true;
    }
    return CopyFileW(source.c_str(), destination.c_str(), FALSE) == TRUE;
}

void DeleteIfExists(const std::wstring& path) {
    if (!path.empty()) {
        DeleteFileW(path.c_str());
    }
}

// Cursor keeps recently refreshed tokens in state.vscdb-wal. immutable=1 ignores
// that WAL and can keep serving an expired access token from the main file.
std::wstring SnapshotCursorDatabase(const std::wstring& dbPath) {
    wchar_t tempDir[MAX_PATH]{};
    wchar_t tempFile[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tempDir) == 0 || GetTempFileNameW(tempDir, L"cux", 0, tempFile) == 0) {
        return {};
    }

    const std::wstring snapshot = tempFile;
    const std::wstring walSource = dbPath + L"-wal";
    const std::wstring shmSource = dbPath + L"-shm";
    const std::wstring walSnapshot = snapshot + L"-wal";
    const std::wstring shmSnapshot = snapshot + L"-shm";

    if (!CopyFileW(dbPath.c_str(), snapshot.c_str(), FALSE) ||
        !CopyIfExists(walSource, walSnapshot) ||
        !CopyIfExists(shmSource, shmSnapshot)) {
        DeleteIfExists(snapshot);
        DeleteIfExists(walSnapshot);
        DeleteIfExists(shmSnapshot);
        return {};
    }
    return snapshot;
}

void DeleteSnapshot(const std::wstring& snapshot) {
    if (snapshot.empty()) {
        return;
    }
    DeleteIfExists(snapshot);
    DeleteIfExists(snapshot + L"-wal");
    DeleteIfExists(snapshot + L"-shm");
}

sqlite3* OpenSqliteReadonly(const std::wstring& dbPath) {
    const std::string uri = BuildSqliteUri(dbPath, "?mode=ro");
    sqlite3* db = nullptr;
    if (!uri.empty()) {
        const int rc = sqlite3_open_v2(uri.c_str(), &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nullptr);
        if (rc == SQLITE_OK && db != nullptr) {
            sqlite3_busy_timeout(db, 250);
            return db;
        }
        if (db != nullptr) {
            sqlite3_close(db);
            db = nullptr;
        }
    }

    const std::wstring native = dbPath;
    std::vector<char> narrow(WideCharToMultiByte(CP_ACP, 0, native.c_str(), -1, nullptr, 0, nullptr, nullptr), '\0');
    if (!narrow.empty()) {
        WideCharToMultiByte(CP_ACP, 0, native.c_str(), -1, narrow.data(), static_cast<int>(narrow.size()), nullptr, nullptr);
        if (sqlite3_open_v2(narrow.data(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK && db != nullptr) {
            sqlite3_busy_timeout(db, 250);
            return db;
        }
    }
    if (db != nullptr) {
        sqlite3_close(db);
    }
    return nullptr;
}

}  // namespace

std::optional<std::string> ReadCursorSqliteItem(const std::wstring& dbPath, const char* key, std::wstring* errorMessage) {
    if (errorMessage != nullptr) {
        errorMessage->clear();
    }
    if (dbPath.empty() || key == nullptr || key[0] == '\0') {
        if (errorMessage != nullptr) {
            *errorMessage = L"invalid sqlite path or key";
        }
        return std::nullopt;
    }

    const std::wstring snapshot = SnapshotCursorDatabase(dbPath);
    sqlite3* db = OpenSqliteReadonly(snapshot.empty() ? dbPath : snapshot);
    if (db == nullptr) {
        DeleteSnapshot(snapshot);
        if (errorMessage != nullptr) {
            *errorMessage = L"cannot open " + dbPath;
        }
        return std::nullopt;
    }

    sqlite3_stmt* stmt = nullptr;
    int rc = sqlite3_prepare_v2(db, "SELECT value FROM ItemTable WHERE key = ?1 LIMIT 1;", -1, &stmt, nullptr);
    if (rc != SQLITE_OK || stmt == nullptr) {
        if (errorMessage != nullptr) {
            *errorMessage = L"sqlite prepare failed: " + ShortenSqliteError(sqlite3_errmsg(db));
        }
        sqlite3_close(db);
        DeleteSnapshot(snapshot);
        return std::nullopt;
    }

    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    std::optional<std::string> value;
    if (rc == SQLITE_ROW) {
        const unsigned char* text = sqlite3_column_text(stmt, 0);
        const int bytes = sqlite3_column_bytes(stmt, 0);
        if (text != nullptr && bytes > 0) {
            value = std::string(reinterpret_cast<const char*>(text), static_cast<size_t>(bytes));
        } else if (text != nullptr) {
            value = std::string();
        }
    } else if (rc != SQLITE_DONE) {
        if (errorMessage != nullptr) {
            *errorMessage = L"sqlite query failed: " + ShortenSqliteError(sqlite3_errmsg(db));
        }
    } else if (errorMessage != nullptr) {
        *errorMessage = L"state.vscdb missing key " + Utf8ToWide(key);
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    DeleteSnapshot(snapshot);

    if (!value.has_value() || value->empty()) {
        if (errorMessage != nullptr && errorMessage->empty()) {
            *errorMessage = L"state.vscdb missing key " + Utf8ToWide(key);
        }
        return std::nullopt;
    }
    return value;
}
