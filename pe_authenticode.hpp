#pragma once

#include <windows.h>
#include <imagehlp.h>

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

namespace drvhash::pe {

struct PeCertLayout {
    size_t checksum_offset = 0;
    size_t sec_dir_offset = 0;
    uint32_t header_checksum = 0;
    uint32_t cert_offset = 0;
    uint32_t cert_size = 0;
};

inline PeCertLayout parse_pe_cert_layout(std::span<const uint8_t> file_bytes) {
    if (file_bytes.size() < sizeof(IMAGE_DOS_HEADER)) {
        throw std::runtime_error("File too small for DOS header");
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file_bytes.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        throw std::runtime_error("Not a valid PE file (missing MZ signature)");
    }
    if (dos->e_lfanew < 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD) > file_bytes.size()) {
        throw std::runtime_error("Invalid PE e_lfanew offset");
    }

    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    DWORD nt_sig = 0;
    std::memcpy(&nt_sig, file_bytes.data() + nt_off, sizeof(DWORD));
    if (nt_sig != IMAGE_NT_SIGNATURE) {
        throw std::runtime_error("Missing PE\\0\\0 signature");
    }

    const size_t opt_off = nt_off + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    WORD magic = 0;
    std::memcpy(&magic, file_bytes.data() + opt_off, sizeof(WORD));

    PeCertLayout layout{};
    IMAGE_DATA_DIRECTORY sec_dir{};

    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (opt_off + sizeof(IMAGE_OPTIONAL_HEADER64) > file_bytes.size()) {
            throw std::runtime_error("Truncated PE32+ optional header");
        }
        const auto* opt64 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(file_bytes.data() + opt_off);
        if (opt64->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_SECURITY) {
            throw std::runtime_error("PE32+ missing security directory");
        }
        layout.checksum_offset = opt_off + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
        layout.sec_dir_offset = opt_off + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) +
                                IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY);
        layout.header_checksum = opt64->CheckSum;
        sec_dir = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (opt_off + sizeof(IMAGE_OPTIONAL_HEADER32) > file_bytes.size()) {
            throw std::runtime_error("Truncated PE32 optional header");
        }
        const auto* opt32 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(file_bytes.data() + opt_off);
        if (opt32->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_SECURITY) {
            throw std::runtime_error("PE32 missing security directory");
        }
        layout.checksum_offset = opt_off + offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum);
        layout.sec_dir_offset = opt_off + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) +
                                IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY);
        layout.header_checksum = opt32->CheckSum;
        sec_dir = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    } else {
        throw std::runtime_error("Unsupported PE optional header magic");
    }

    if (sec_dir.VirtualAddress == 0 || sec_dir.Size == 0) {
        throw std::runtime_error("no embedded authenticode signature");
    }
    if (sec_dir.Size < 12 || static_cast<size_t>(sec_dir.VirtualAddress) + sec_dir.Size != file_bytes.size()) {
        throw std::runtime_error("WIN_CERTIFICATE not aligned to EOF");
    }
    if ((sec_dir.VirtualAddress & 3u) != 0) {
        throw std::runtime_error("WIN_CERTIFICATE offset not 4-byte aligned");
    }

    DWORD dw_len = 0;
    WORD w_rev = 0;
    WORD w_type = 0;
    std::memcpy(&dw_len, file_bytes.data() + sec_dir.VirtualAddress, 4);
    std::memcpy(&w_rev, file_bytes.data() + sec_dir.VirtualAddress + 4, 2);
    std::memcpy(&w_type, file_bytes.data() + sec_dir.VirtualAddress + 6, 2);
    if (w_rev != 0x0200 || w_type != 0x0002 || dw_len <= 8 || dw_len > sec_dir.Size) {
        throw std::runtime_error("invalid WIN_CERTIFICATE header");
    }

    layout.cert_offset = sec_dir.VirtualAddress;
    layout.cert_size = sec_dir.Size;
    return layout;
}

inline uint32_t compute_pe_checksum(std::span<const uint8_t> pe_bytes) {
    DWORD header_sum = 0;
    DWORD check_sum = 0;
    if (!CheckSumMappedFile(const_cast<uint8_t*>(pe_bytes.data()),
                            static_cast<DWORD>(pe_bytes.size()),
                            &header_sum,
                            &check_sum)) {
        throw std::runtime_error("CheckSumMappedFile failed");
    }
    return check_sum;
}

inline std::vector<uint8_t> rebuild_pe_with_pkcs7(
    std::span<const uint8_t> orig_pe,
    const PeCertLayout& layout,
    std::span<const uint8_t> new_content_info_der)
{
    const size_t unpadded = 8 + new_content_info_der.size();
    const size_t pad = (8 - (unpadded % 8)) % 8;
    const uint32_t dw_len = static_cast<uint32_t>(unpadded + pad);

    std::vector<uint8_t> out;
    out.reserve(layout.cert_offset + dw_len);
    out.insert(out.end(), orig_pe.begin(), orig_pe.begin() + layout.cert_offset);

    const WORD w_rev = 0x0200;
    const WORD w_type = 0x0002;
    out.resize(layout.cert_offset + dw_len, 0);
    std::memcpy(out.data() + layout.cert_offset, &dw_len, 4);
    std::memcpy(out.data() + layout.cert_offset + 4, &w_rev, 2);
    std::memcpy(out.data() + layout.cert_offset + 6, &w_type, 2);
    std::memcpy(out.data() + layout.cert_offset + 8, new_content_info_der.data(), new_content_info_der.size());

    IMAGE_DATA_DIRECTORY new_dir{layout.cert_offset, dw_len};
    std::memcpy(out.data() + layout.sec_dir_offset, &new_dir, sizeof(new_dir));

    const uint32_t new_cksum = compute_pe_checksum(out);
    std::memcpy(out.data() + layout.checksum_offset, &new_cksum, sizeof(new_cksum));
    return out;
}

}
