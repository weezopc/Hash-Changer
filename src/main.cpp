#include "der_pkcs7.hpp"
#include "pe_authenticode.hpp"
#include "win_verify.hpp"

#include <windows.h>
#include <commdlg.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

void clear_console() {
    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (h_out == INVALID_HANDLE_VALUE || !GetConsoleMode(h_out, &mode)) {
        return;
    }
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    if (!GetConsoleScreenBufferInfo(h_out, &csbi)) {
        return;
    }
    const DWORD cells = static_cast<DWORD>(csbi.dwSize.X) * static_cast<DWORD>(csbi.dwSize.Y);
    const COORD origin{0, 0};
    DWORD written = 0;
    FillConsoleOutputCharacterW(h_out, L' ', cells, origin, &written);
    FillConsoleOutputAttribute(h_out, csbi.wAttributes, cells, origin, &written);
    SetConsoleCursorPosition(h_out, origin);
}

void wait_if_own_console() {
    DWORD pids[4]{};
    if (GetConsoleProcessList(pids, 4) != 1) {
        return;
    }
    HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (h_in == INVALID_HANDLE_VALUE || !GetConsoleMode(h_in, &mode)) {
        return;
    }
    FlushConsoleInputBuffer(h_in);
    INPUT_RECORD rec{};
    DWORD read = 0;
    while (ReadConsoleInputW(h_in, &rec, 1, &read)) {
        if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown) {
            break;
        }
    }
}

std::optional<fs::path> pick_driver_dialog() {
    wchar_t file_buf[4096]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetConsoleWindow();
    ofn.lpstrFilter = L"Driver Files (*.sys)\0*.sys\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = static_cast<DWORD>(std::size(file_buf));
    ofn.lpstrTitle = L"by weez";
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR;

    if (!GetOpenFileNameW(&ofn)) {
        return std::nullopt;
    }
    return fs::path(file_buf);
}

std::vector<uint8_t> read_file_bytes(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    if (!ifs) throw std::runtime_error("failed to open file");
    const auto sz = ifs.tellg();
    if (sz <= 0) throw std::runtime_error("empty file");
    std::vector<uint8_t> data(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (!ifs.read(reinterpret_cast<char*>(data.data()), sz)) {
        throw std::runtime_error("failed to read file");
    }
    return data;
}

void write_file_bytes(const fs::path& p, std::span<const uint8_t> data) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) throw std::runtime_error("failed to write temp file");
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!ofs) throw std::runtime_error("write failed");
}

struct TempCleanup {
    fs::path path;
    bool active = false;
    ~TempCleanup() {
        if (active) {
            std::error_code ec;
            fs::remove(path, ec);
        }
    }
};

void step_line(const char* text) {
    std::printf("%s\n", text);
    std::fflush(stdout);
}

bool process_driver(const fs::path& target) {
    try {
        clear_console();

        step_line("# detecting pe");
        const auto orig_bytes = read_file_bytes(target);
        const auto orig_layout = drvhash::pe::parse_pe_cert_layout(orig_bytes);
        const std::string orig_sha = drvhash::verify::sha256_bytes(orig_bytes);
        const std::string orig_auth = drvhash::verify::authentihash_sha256(orig_bytes, orig_layout);

        step_line("# verifying signature");
        const auto orig_sig = drvhash::verify::verify_file_signature(target.wstring());

        step_line("# mutating unauthenticated attributes");
        std::array<uint8_t, 16> rnd{};
        drvhash::verify::fill_random_bytes(rnd);
        const auto asn1_slice = std::span<const uint8_t>(orig_bytes).subspan(
            orig_layout.cert_offset + 8,
            orig_layout.cert_size - 8);
        const auto mut = drvhash::der::mutate_authenticode_der(asn1_slice, rnd, true);

        step_line("# rebuilding checksum");
        const auto new_bytes = drvhash::pe::rebuild_pe_with_pkcs7(orig_bytes, orig_layout, mut.content_info_der);
        const auto new_layout = drvhash::pe::parse_pe_cert_layout(new_bytes);
        const std::string new_sha = drvhash::verify::sha256_bytes(new_bytes);
        const std::string new_auth = drvhash::verify::authentihash_sha256(new_bytes, new_layout);

        if (new_sha == orig_sha || new_auth != orig_auth) {
            throw std::runtime_error("hash invariant check failed");
        }

        step_line("# verifying output");
        TempCleanup tmp{target.wstring() + L".drvhash_tmp." + std::to_wstring(GetCurrentProcessId()), true};
        write_file_bytes(tmp.path, new_bytes);
        const auto new_sig = drvhash::verify::verify_file_signature(tmp.path.wstring());

        if (orig_sig.win_verify_trust_hr == S_OK && new_sig.win_verify_trust_hr != S_OK) {
            throw std::runtime_error("signature verification failed");
        }
        if (new_sig.win_verify_trust_hr == static_cast<LONG>(TRUST_E_BAD_DIGEST) ||
            new_sig.win_verify_trust_hr == static_cast<LONG>(TRUST_E_MALFORMED_SIGNATURE)) {
            throw std::runtime_error("invalid digest or signature format");
        }

        const DWORD attrs = GetFileAttributesW(target.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
            SetFileAttributesW(target.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
        }

        if (!MoveFileExW(tmp.path.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw std::runtime_error("failed to replace target file");
        }
        tmp.active = false;

        step_line("succesfully changed hash");
        return true;
    } catch (const std::exception& ex) {
        std::printf("# error: %s\n", ex.what());
        std::fflush(stdout);
        return false;
    }
}

}

int wmain() {
    SetConsoleTitleW(L"by weez");
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    step_line("looking for driver");
    const auto target = pick_driver_dialog();
    if (!target.has_value()) {
        return 1;
    }

    const bool ok = process_driver(*target);
    wait_if_own_console();
    return ok ? 0 : 1;
}
