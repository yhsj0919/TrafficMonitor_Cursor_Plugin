#include "CursorDpop.h"

#include "CursorSafeStorage.h"
#include "CursorUsageCore.h"
#include "JsonLite.h"

#include <Windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

#include <cstring>
#include <ctime>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")

namespace {

std::string Base64UrlEncode(const unsigned char* data, size_t size) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string output;
    output.reserve(((size + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < size) {
        const unsigned int n = (static_cast<unsigned int>(data[i]) << 16) |
            (static_cast<unsigned int>(data[i + 1]) << 8) |
            static_cast<unsigned int>(data[i + 2]);
        output.push_back(kTable[(n >> 18) & 63]);
        output.push_back(kTable[(n >> 12) & 63]);
        output.push_back(kTable[(n >> 6) & 63]);
        output.push_back(kTable[n & 63]);
        i += 3;
    }
    if (i < size) {
        unsigned int n = static_cast<unsigned int>(data[i]) << 16;
        output.push_back(kTable[(n >> 18) & 63]);
        if (i + 1 < size) {
            n |= static_cast<unsigned int>(data[i + 1]) << 8;
            output.push_back(kTable[(n >> 12) & 63]);
            output.push_back(kTable[(n >> 6) & 63]);
        } else {
            output.push_back(kTable[(n >> 12) & 63]);
        }
    }
    return output;
}

std::optional<std::vector<unsigned char>> Base64UrlDecode(std::string_view text) {
    std::string normalized(text);
    for (char& ch : normalized) {
        if (ch == '-') {
            ch = '+';
        } else if (ch == '_') {
            ch = '/';
        }
    }
    while (normalized.size() % 4 != 0) {
        normalized.push_back('=');
    }

    DWORD size = 0;
    if (!CryptStringToBinaryA(normalized.c_str(), static_cast<DWORD>(normalized.size()), CRYPT_STRING_BASE64,
                              nullptr, &size, nullptr, nullptr)) {
        return std::nullopt;
    }
    std::vector<unsigned char> output(size);
    if (!CryptStringToBinaryA(normalized.c_str(), static_cast<DWORD>(normalized.size()), CRYPT_STRING_BASE64,
                              output.data(), &size, nullptr, nullptr)) {
        return std::nullopt;
    }
    output.resize(size);
    return output;
}

std::string CanonicalHtu(const std::string& htu) {
    const auto hash = htu.find('#');
    const auto query = htu.find('?');
    size_t end = htu.size();
    if (hash != std::string::npos) {
        end = hash;
    }
    if (query != std::string::npos && query < end) {
        end = query;
    }
    return htu.substr(0, end);
}

std::optional<CursorDpopKey> ParseDpopMaterial(const jsonlite::Value& root, std::wstring* errorMessage) {
    CursorDpopKey key;
    if (const jsonlite::Value* kind = root.Find("kind"); kind != nullptr) {
        auto kindText = kind->AsString();
        if (kindText.has_value() && *kindText == "hardware-p256") {
            key.hardware = true;
            if (auto provider = root.Find("provider") ? root.Find("provider")->AsString() : std::nullopt) {
                key.provider = std::string(*provider);
            }
            if (auto keyId = root.Find("keyId") ? root.Find("keyId")->AsString() : std::nullopt) {
                key.keyId = std::string(*keyId);
            }
            const jsonlite::Value* publicJwk = root.Find("publicJwk");
            if (publicJwk == nullptr || key.provider.empty() || key.keyId.empty()) {
                if (errorMessage != nullptr) {
                    *errorMessage = L"Cursor hardware DPoP key is incomplete";
                }
                return std::nullopt;
            }
            auto x = publicJwk->Find("x") ? publicJwk->Find("x")->AsString() : std::nullopt;
            auto y = publicJwk->Find("y") ? publicJwk->Find("y")->AsString() : std::nullopt;
            if (!x.has_value() || !y.has_value()) {
                if (errorMessage != nullptr) {
                    *errorMessage = L"Cursor hardware DPoP public key is incomplete";
                }
                return std::nullopt;
            }
            key.x = std::string(*x);
            key.y = std::string(*y);
            return key;
        }
        if (kindText.has_value() && *kindText == "webcrypto-p256") {
            const jsonlite::Value* publicJwk = root.Find("publicJwk");
            auto d = root.Find("privateKeyD") ? root.Find("privateKeyD")->AsString() : std::nullopt;
            auto x = publicJwk && publicJwk->Find("x") ? publicJwk->Find("x")->AsString() : std::nullopt;
            auto y = publicJwk && publicJwk->Find("y") ? publicJwk->Find("y")->AsString() : std::nullopt;
            if (!x.has_value() || !y.has_value() || !d.has_value()) {
                if (errorMessage != nullptr) {
                    *errorMessage = L"Cursor software DPoP key is incomplete";
                }
                return std::nullopt;
            }
            key.x = std::string(*x);
            key.y = std::string(*y);
            key.d = std::string(*d);
            return key;
        }
    }

    auto kty = root.Find("kty") ? root.Find("kty")->AsString() : std::nullopt;
    auto crv = root.Find("crv") ? root.Find("crv")->AsString() : std::nullopt;
    auto x = root.Find("x") ? root.Find("x")->AsString() : std::nullopt;
    auto y = root.Find("y") ? root.Find("y")->AsString() : std::nullopt;
    auto d = root.Find("d") ? root.Find("d")->AsString() : std::nullopt;
    if (kty.has_value() && *kty == "EC" && crv.has_value() && *crv == "P-256" &&
        x.has_value() && y.has_value() && d.has_value()) {
        key.x = std::string(*x);
        key.y = std::string(*y);
        key.d = std::string(*d);
        return key;
    }

    if (errorMessage != nullptr) {
        *errorMessage = L"unsupported Cursor DPoP key format";
    }
    return std::nullopt;
}

std::optional<std::vector<unsigned char>> ParseBufferBytes(const jsonlite::Value& root) {
    const jsonlite::Value* type = root.Find("type");
    const jsonlite::Value* data = root.Find("data");
    if (type == nullptr || data == nullptr) {
        return std::nullopt;
    }
    auto typeText = type->AsString();
    const jsonlite::Value::Array* array = data->AsArray();
    if (!typeText.has_value() || *typeText != "Buffer" || array == nullptr) {
        return std::nullopt;
    }
    std::vector<unsigned char> bytes;
    bytes.reserve(array->size());
    for (const jsonlite::Value& item : *array) {
        auto number = item.AsInt();
        if (!number.has_value() || *number < 0 || *number > 255) {
            return std::nullopt;
        }
        bytes.push_back(static_cast<unsigned char>(*number));
    }
    return bytes;
}

bool PadCoord(std::vector<unsigned char> input, unsigned char output[32]) {
    if (input.size() > 32) {
        return false;
    }
    memset(output, 0, 32);
    memcpy(output + (32 - input.size()), input.data(), input.size());
    return true;
}

std::optional<std::vector<unsigned char>> SignSoftwareEs256(const CursorDpopKey& key,
                                                            const unsigned char* hash,
                                                            ULONG hashLen,
                                                            std::wstring* errorMessage) {
    auto x = Base64UrlDecode(key.x);
    auto y = Base64UrlDecode(key.y);
    auto d = Base64UrlDecode(key.d);
    unsigned char xb[32], yb[32], db[32];
    if (!x.has_value() || !y.has_value() || !d.has_value() ||
        !PadCoord(*x, xb) || !PadCoord(*y, yb) || !PadCoord(*d, db)) {
        if (errorMessage != nullptr) {
            *errorMessage = L"Cursor software DPoP key coordinates are invalid";
        }
        return std::nullopt;
    }

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE keyHandle = nullptr;
    std::optional<std::vector<unsigned char>> signature;
    std::vector<unsigned char> blob(sizeof(BCRYPT_ECCKEY_BLOB) + 96);
    auto* header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    header->dwMagic = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
    header->cbKey = 32;
    memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), xb, 32);
    memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + 32, yb, 32);
    memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + 64, db, 32);

    do {
        if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0) {
            break;
        }
        if (BCryptImportKeyPair(algorithm, nullptr, BCRYPT_ECCPRIVATE_BLOB, &keyHandle,
                                blob.data(), static_cast<ULONG>(blob.size()), 0) != 0) {
            break;
        }
        ULONG sigLen = 0;
        if (BCryptSignHash(keyHandle, nullptr, const_cast<PUCHAR>(hash), hashLen, nullptr, 0, &sigLen, 0) != 0) {
            break;
        }
        std::vector<unsigned char> output(sigLen);
        if (BCryptSignHash(keyHandle, nullptr, const_cast<PUCHAR>(hash), hashLen,
                           output.data(), sigLen, &sigLen, 0) != 0) {
            break;
        }
        output.resize(sigLen);
        signature = std::move(output);
    } while (false);

    if (keyHandle != nullptr) {
        BCryptDestroyKey(keyHandle);
    }
    if (algorithm != nullptr) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    SecureZeroMemory(db, sizeof(db));
    SecureZeroMemory(blob.data(), blob.size());
    if (!signature.has_value() && errorMessage != nullptr && errorMessage->empty()) {
        *errorMessage = L"BCryptSignHash failed for Cursor software DPoP key";
    }
    return signature;
}

const wchar_t* MapHardwareProvider(const std::string& provider) {
    if (provider == "windows-tpm") {
        return MS_PLATFORM_CRYPTO_PROVIDER;
    }
    if (provider == "windows-ksp") {
        return MS_KEY_STORAGE_PROVIDER;
    }
    return nullptr;
}

std::optional<std::vector<unsigned char>> SignHardwareEs256(const CursorDpopKey& key,
                                                            const unsigned char* hash,
                                                            DWORD hashLen,
                                                            std::wstring* errorMessage) {
    const wchar_t* providerName = MapHardwareProvider(key.provider);
    std::wstring providerWide = providerName != nullptr ? providerName : Utf8ToWide(key.provider);
    const std::wstring keyIdWide = Utf8ToWide(key.keyId);
    if (providerWide.empty() || keyIdWide.empty()) {
        if (errorMessage != nullptr) {
            *errorMessage = L"Cursor hardware DPoP provider or key id is empty";
        }
        return std::nullopt;
    }

    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE keyHandle = 0;
    std::optional<std::vector<unsigned char>> signature;
    SECURITY_STATUS status = NCryptOpenStorageProvider(&provider, providerWide.c_str(), 0);
    if (status == ERROR_SUCCESS) {
        status = NCryptOpenKey(provider, &keyHandle, keyIdWide.c_str(), 0, NCRYPT_SILENT_FLAG);
        if (status != ERROR_SUCCESS) {
            status = NCryptOpenKey(provider, &keyHandle, keyIdWide.c_str(), 0, 0);
        }
    }
    if (status == ERROR_SUCCESS) {
        DWORD sigLen = 0;
        status = NCryptSignHash(keyHandle, nullptr, const_cast<PBYTE>(hash), hashLen, nullptr, 0, &sigLen, 0);
        if (status == ERROR_SUCCESS && sigLen > 0) {
            std::vector<unsigned char> output(sigLen);
            status = NCryptSignHash(keyHandle, nullptr, const_cast<PBYTE>(hash), hashLen,
                                    output.data(), sigLen, &sigLen, 0);
            if (status == ERROR_SUCCESS) {
                output.resize(sigLen);
                signature = std::move(output);
            }
        }
    }

    if (keyHandle != 0) {
        NCryptFreeObject(keyHandle);
    }
    if (provider != 0) {
        NCryptFreeObject(provider);
    }
    if (!signature.has_value() && errorMessage != nullptr) {
        *errorMessage = L"NCryptSignHash failed for Cursor hardware DPoP key";
    }
    return signature;
}

std::optional<std::vector<unsigned char>> Sha256(const std::string& text) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::optional<std::vector<unsigned char>> digest;
    do {
        if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
            break;
        }
        if (BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) != 0) {
            break;
        }
        if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(text.data())),
                           static_cast<ULONG>(text.size()), 0) != 0) {
            break;
        }
        std::vector<unsigned char> output(32);
        if (BCryptFinishHash(hash, output.data(), static_cast<ULONG>(output.size()), 0) != 0) {
            break;
        }
        digest = std::move(output);
    } while (false);
    if (hash != nullptr) {
        BCryptDestroyHash(hash);
    }
    if (algorithm != nullptr) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    return digest;
}

}  // namespace

std::optional<CursorDpopKey> ParseCursorDpopKey(const std::string& stored,
                                                const std::wstring& authPathHint,
                                                std::wstring* errorMessage) {
    if (errorMessage != nullptr) {
        errorMessage->clear();
    }
    if (stored.empty()) {
        if (errorMessage != nullptr) {
            *errorMessage = L"empty Cursor DPoP key";
        }
        return std::nullopt;
    }

    std::string material = stored;
    if (IsCursorSafeStorageToken(stored)) {
        auto decrypted = ResolveCursorAccessToken(stored, authPathHint, errorMessage);
        if (!decrypted.has_value()) {
            return std::nullopt;
        }
        material = std::move(*decrypted);
    }

    jsonlite::Parser parser(material);
    auto root = parser.Parse();
    if (!root.has_value()) {
        if (errorMessage != nullptr) {
            *errorMessage = L"Cursor DPoP key JSON parse failed";
        }
        return std::nullopt;
    }

    if (auto bytes = ParseBufferBytes(*root); bytes.has_value()) {
        auto decrypted = DecryptCursorSafeStorageRaw(bytes->data(), bytes->size(), authPathHint, errorMessage);
        if (!decrypted.has_value()) {
            return std::nullopt;
        }
        jsonlite::Parser inner(*decrypted);
        root = inner.Parse();
        if (!root.has_value()) {
            if (errorMessage != nullptr) {
                *errorMessage = L"decrypted Cursor DPoP key JSON parse failed";
            }
            return std::nullopt;
        }
        return ParseDpopMaterial(*root, errorMessage);
    }

    return ParseDpopMaterial(*root, errorMessage);
}

std::optional<std::string> SignCursorDpopProof(const CursorDpopKey& key,
                                               const std::string& htm,
                                               const std::string& htu,
                                               std::wstring* errorMessage) {
    if (errorMessage != nullptr) {
        errorMessage->clear();
    }

    unsigned char nonce[16]{};
    if (BCryptGenRandom(nullptr, nonce, sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        if (errorMessage != nullptr) {
            *errorMessage = L"cannot generate DPoP jti";
        }
        return std::nullopt;
    }

    std::string method = htm;
    for (char& ch : method) {
        if (ch >= 'a' && ch <= 'z') {
            ch = static_cast<char>(ch - 'a' + 'A');
        }
    }

    const std::string header = std::string("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"") +
        key.x + "\",\"y\":\"" + key.y + "\"}}";
    const std::string payload = std::string("{\"jti\":\"") + Base64UrlEncode(nonce, sizeof(nonce)) +
        "\",\"htm\":\"" + method + "\",\"htu\":\"" + CanonicalHtu(htu) +
        "\",\"iat\":" + std::to_string(static_cast<long long>(std::time(nullptr))) + "}";
    const std::string signingInput =
        Base64UrlEncode(reinterpret_cast<const unsigned char*>(header.data()), header.size()) + "." +
        Base64UrlEncode(reinterpret_cast<const unsigned char*>(payload.data()), payload.size());

    auto hash = Sha256(signingInput);
    if (!hash.has_value()) {
        if (errorMessage != nullptr) {
            *errorMessage = L"cannot hash DPoP signing input";
        }
        return std::nullopt;
    }

    auto signature = key.hardware
        ? SignHardwareEs256(key, hash->data(), static_cast<DWORD>(hash->size()), errorMessage)
        : SignSoftwareEs256(key, hash->data(), static_cast<ULONG>(hash->size()), errorMessage);
    if (!signature.has_value()) {
        return std::nullopt;
    }
    return signingInput + "." + Base64UrlEncode(signature->data(), signature->size());
}
