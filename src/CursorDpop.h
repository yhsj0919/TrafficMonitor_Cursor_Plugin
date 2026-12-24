#pragma once

#include <optional>
#include <string>

struct CursorDpopKey {
    bool hardware = false;
    std::string x;
    std::string y;
    std::string d;
    std::string provider;
    std::string keyId;
};

// Parse cursorAuth/dpopKey from state.vscdb. Encrypted Buffer payloads are
// unwrapped with the same safe-storage key as access tokens.
std::optional<CursorDpopKey> ParseCursorDpopKey(const std::string& stored,
                                                const std::wstring& authPathHint,
                                                std::wstring* errorMessage);

// Create a DPoP proof JWT for the given HTTP method and URL.
std::optional<std::string> SignCursorDpopProof(const CursorDpopKey& key,
                                               const std::string& htm,
                                               const std::string& htu,
                                               std::wstring* errorMessage);
