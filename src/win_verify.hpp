#pragma once

#include "pe_authenticode.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <stdexcept>
#include <string>

namespace drvhash::verify {

struct AlgGuard {
    BCRYPT_ALG_HANDLE h = nullptr;
    ~AlgGuard() { if (h) BCryptCloseAlgorithmProvider(h, 0); }
};

struct HashGuard {
    BCRYPT_HASH_HANDLE h = nullptr;
    ~HashGuard() { if (h) BCryptDestroyHash(h); }
};

struct CryptMsgGuard {
    HCRYPTMSG msg = nullptr;
    HCERTSTORE store = nullptr;
    ~CryptMsgGuard() {
        if (msg) CryptMsgClose(msg);
        if (store) CertCloseStore(store, 0);
    }
};

struct CertCtxGuard {
    PCCERT_CONTEXT ctx = nullptr;
    ~CertCtxGuard() { if (ctx) CertFreeCertificateContext(ctx); }
};

inline std::string to_hex_upper(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

inline void fill_random_bytes(std::span<uint8_t> dst) {
    const NTSTATUS st = BCryptGenRandom(
        nullptr,
        dst.data(),
        static_cast<ULONG>(dst.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st < 0) {
        throw std::runtime_error("BCryptGenRandom failed");
    }
}

inline std::string sha256_bytes(std::span<const uint8_t> data) {
    AlgGuard alg;
    if (BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        throw std::runtime_error("BCryptOpenAlgorithmProvider(SHA256) failed");
    }
    HashGuard hash;
    if (BCryptCreateHash(alg.h, &hash.h, nullptr, 0, nullptr, 0, 0) < 0) {
        throw std::runtime_error("BCryptCreateHash failed");
    }
    if (!data.empty() && BCryptHashData(hash.h, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0) < 0) {
        throw std::runtime_error("BCryptHashData failed");
    }
    std::array<uint8_t, 32> digest{};
    if (BCryptFinishHash(hash.h, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0) {
        throw std::runtime_error("BCryptFinishHash failed");
    }
    return to_hex_upper(digest);
}

inline std::string authentihash_sha256(std::span<const uint8_t> pe_bytes, const pe::PeCertLayout& layout) {
    AlgGuard alg;
    if (BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        throw std::runtime_error("BCryptOpenAlgorithmProvider(SHA256) failed");
    }
    HashGuard hash;
    if (BCryptCreateHash(alg.h, &hash.h, nullptr, 0, nullptr, 0, 0) < 0) {
        throw std::runtime_error("BCryptCreateHash failed");
    }

    auto feed = [&](size_t start, size_t end) {
        if (end > start) {
            if (BCryptHashData(hash.h, const_cast<PUCHAR>(pe_bytes.data() + start), static_cast<ULONG>(end - start), 0) < 0) {
                throw std::runtime_error("BCryptHashData failed");
            }
        }
    };

    feed(0, layout.checksum_offset);
    feed(layout.checksum_offset + 4, layout.sec_dir_offset);
    feed(layout.sec_dir_offset + 8, layout.cert_offset);

    std::array<uint8_t, 32> digest{};
    if (BCryptFinishHash(hash.h, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0) {
        throw std::runtime_error("BCryptFinishHash failed");
    }
    return to_hex_upper(digest);
}

struct SignatureSummary {
    LONG win_verify_trust_hr = E_FAIL;
    DWORD signer_count = 0;
    DWORD cert_count = 0;
    std::wstring signer_name;
};

inline std::wstring cert_display_name(PCCERT_CONTEXT ctx) {
    if (!ctx) return L"(none)";
    DWORD len = CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
    if (len <= 1) return L"(unknown)";
    std::wstring name(len - 1, L'\0');
    CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name.data(), len);
    return name;
}

inline SignatureSummary verify_file_signature(const std::wstring& path) {
    SignatureSummary sum{};

    GUID policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();

    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &file_info;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_SAFER_FLAG;

    sum.win_verify_trust_hr = WinVerifyTrust(nullptr, &policy_guid, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy_guid, &wtd);

    CryptMsgGuard cm;
    DWORD enc = 0, ctype = 0, ftype = 0;
    if (CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path.c_str(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &enc,
            &ctype,
            &ftype,
            &cm.store,
            &cm.msg,
            nullptr)) {
        DWORD cb = sizeof(DWORD);
        CryptMsgGetParam(cm.msg, CMSG_SIGNER_COUNT_PARAM, 0, &sum.signer_count, &cb);
        cb = sizeof(DWORD);
        CryptMsgGetParam(cm.msg, CMSG_CERT_COUNT_PARAM, 0, &sum.cert_count, &cb);

        if (sum.signer_count > 0) {
            DWORD si_sz = 0;
            if (CryptMsgGetParam(cm.msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &si_sz) && si_sz > 0) {
                std::vector<uint8_t> si_buf(si_sz);
                if (CryptMsgGetParam(cm.msg, CMSG_SIGNER_INFO_PARAM, 0, si_buf.data(), &si_sz)) {
                    const auto* si = reinterpret_cast<const CMSG_SIGNER_INFO*>(si_buf.data());
                    CERT_INFO ci{};
                    ci.Issuer = si->Issuer;
                    ci.SerialNumber = si->SerialNumber;
                    CertCtxGuard ctx{CertFindCertificateInStore(
                        cm.store,
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &ci,
                        nullptr)};
                    sum.signer_name = cert_display_name(ctx.ctx);
                }
            }
        }
    }
    return sum;
}

}
