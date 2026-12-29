#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace drvhash::der {

struct Tlv {
    uint8_t tag = 0;
    size_t header_len = 0;
    size_t value_len = 0;
    size_t start = 0;
    size_t value_start = 0;
    size_t end = 0;
};

inline Tlv parse_tlv(std::span<const uint8_t> buf, size_t offset = 0) {
    if (offset + 2 > buf.size()) {
        throw std::runtime_error("DER TLV header truncated");
    }
    const uint8_t tag = buf[offset];
    if ((tag & 0x1F) == 0x1F) {
        throw std::runtime_error("High-tag-number DER form not supported");
    }
    const uint8_t l0 = buf[offset + 1];
    size_t hdr_len = 2;
    size_t val_len = 0;
    if ((l0 & 0x80) == 0) {
        val_len = l0;
    } else {
        const size_t nbytes = l0 & 0x7F;
        if (nbytes == 0 || nbytes > 4 || offset + 2 + nbytes > buf.size()) {
            throw std::runtime_error("Invalid DER indefinite or out-of-bounds length");
        }
        hdr_len = 2 + nbytes;
        for (size_t i = 0; i < nbytes; ++i) {
            val_len = (val_len << 8) | buf[offset + 2 + i];
        }
    }
    const size_t val_start = offset + hdr_len;
    if (val_len > buf.size() - val_start) {
        throw std::runtime_error("DER TLV value exceeds buffer");
    }
    return Tlv{tag, hdr_len, val_len, offset, val_start, val_start + val_len};
}

inline std::vector<uint8_t> encode_length(size_t n) {
    if (n < 0x80) {
        return {static_cast<uint8_t>(n)};
    }
    std::vector<uint8_t> octets;
    size_t tmp = n;
    while (tmp > 0) {
        octets.push_back(static_cast<uint8_t>(tmp & 0xFF));
        tmp >>= 8;
    }
    std::reverse(octets.begin(), octets.end());
    std::vector<uint8_t> out;
    out.reserve(1 + octets.size());
    out.push_back(static_cast<uint8_t>(0x80 | octets.size()));
    out.insert(out.end(), octets.begin(), octets.end());
    return out;
}

inline std::vector<uint8_t> wrap_tlv(uint8_t tag, std::span<const uint8_t> value) {
    auto len_bytes = encode_length(value.size());
    std::vector<uint8_t> out;
    out.reserve(1 + len_bytes.size() + value.size());
    out.push_back(tag);
    out.insert(out.end(), len_bytes.begin(), len_bytes.end());
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

inline std::vector<uint8_t> encode_oid(std::initializer_list<uint32_t> arcs) {
    if (arcs.size() < 2) {
        throw std::runtime_error("OID must have at least 2 arcs");
    }
    auto it = arcs.begin();
    uint32_t first = *it++;
    uint32_t second = *it++;
    std::vector<uint8_t> body;
    body.push_back(static_cast<uint8_t>(first * 40 + second));
    for (; it != arcs.end(); ++it) {
        uint32_t v = *it;
        if (v == 0) {
            body.push_back(0);
            continue;
        }
        uint8_t stack[8];
        int count = 0;
        while (v > 0) {
            stack[count++] = static_cast<uint8_t>(v & 0x7F);
            v >>= 7;
        }
        for (int i = count - 1; i >= 0; --i) {
            uint8_t b = stack[i];
            if (i > 0) b |= 0x80;
            body.push_back(b);
        }
    }
    return wrap_tlv(0x06, body);
}

inline std::string decode_oid(std::span<const uint8_t> raw) {
    if (raw.empty()) return {};
    std::string out = std::to_string(raw[0] / 40) + "." + std::to_string(raw[0] % 40);
    uint64_t acc = 0;
    for (size_t i = 1; i < raw.size(); ++i) {
        acc = (acc << 7) | (raw[i] & 0x7F);
        if ((raw[i] & 0x80) == 0) {
            out += "." + std::to_string(acc);
            acc = 0;
        }
    }
    return out;
}

inline bool contains_bytes(std::span<const uint8_t> haystack, std::span<const uint8_t> needle) {
    if (needle.empty() || haystack.size() < needle.size()) return false;
    return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) != haystack.end();
}

inline bool has_authenticode_sealing(std::span<const uint8_t> blob) {
    static constexpr uint8_t kIntentToSeal[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x02};
    static constexpr uint8_t kSealingSig[]   = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x03};
    return contains_bytes(blob, kIntentToSeal) || contains_bytes(blob, kSealingSig);
}

inline void append_span(std::vector<uint8_t>& dst, std::span<const uint8_t> src) {
    dst.insert(dst.end(), src.begin(), src.end());
}

struct MutationResult {
    std::vector<uint8_t> content_info_der;
    bool promoted_nested_whql = false;
};

inline std::optional<std::vector<uint8_t>> find_nested_signature(std::span<const uint8_t> ci) {
    const Tlv outer = parse_tlv(ci, 0);
    const Tlv oid = parse_tlv(ci, outer.value_start);
    const Tlv a0 = parse_tlv(ci, oid.end);
    const Tlv sd = parse_tlv(ci, a0.value_start);

    size_t pos = sd.value_start;
    std::optional<Tlv> last_set;
    while (pos < sd.end) {
        const Tlv child = parse_tlv(ci, pos);
        if (child.tag == 0x31) {
            last_set = child;
        }
        pos = child.end;
    }
    if (!last_set.has_value() || last_set->value_len == 0) return std::nullopt;

    const Tlv si = parse_tlv(ci, last_set->value_start);
    size_t spos = si.value_start;
    while (spos < si.end) {
        const Tlv sf = parse_tlv(ci, spos);
        if (sf.tag == 0xA1) {
            size_t apos = sf.value_start;
            while (apos < sf.end) {
                const Tlv attr = parse_tlv(ci, apos);
                const Tlv a_oid = parse_tlv(ci, attr.value_start);
                if (decode_oid(ci.subspan(a_oid.value_start, a_oid.value_len)) == "1.3.6.1.4.1.311.2.4.1") {
                    const Tlv aset = parse_tlv(ci, a_oid.end);
                    const Tlv nested = parse_tlv(ci, aset.value_start);
                    return std::vector<uint8_t>(ci.begin() + nested.start, ci.begin() + nested.end);
                }
                apos = attr.end;
            }
        }
        spos = sf.end;
    }
    return std::nullopt;
}

inline bool outer_has_wdk_test_cert(std::span<const uint8_t> ci) {
    const Tlv outer = parse_tlv(ci, 0);
    const Tlv oid = parse_tlv(ci, outer.value_start);
    const Tlv a0 = parse_tlv(ci, oid.end);
    const Tlv sd = parse_tlv(ci, a0.value_start);
    size_t pos = sd.value_start;
    while (pos < sd.end) {
        const Tlv child = parse_tlv(ci, pos);
        if (child.tag == 0xA0) {
            static constexpr uint8_t kWdk[] = {'W', 'D', 'K', 'T', 'e', 's', 't', 'C', 'e', 'r', 't'};
            return contains_bytes(ci.subspan(child.value_start, child.value_len), kWdk);
        }
        pos = child.end;
    }
    return false;
}

inline MutationResult mutate_authenticode_der(
    std::span<const uint8_t> raw_asn1,
    std::span<const uint8_t, 16> random_payload,
    bool auto_promote_wdk_nested)
{
    const Tlv top = parse_tlv(raw_asn1, 0);
    std::vector<uint8_t> ci(raw_asn1.begin(), raw_asn1.begin() + top.end);

    if (has_authenticode_sealing(ci)) {
        throw std::runtime_error("Binary uses Authenticode Sealing (2.4.2/2.4.3); cannot mutate without invalidating seal");
    }

    bool promoted = false;
    if (auto_promote_wdk_nested && outer_has_wdk_test_cert(ci)) {
        if (auto nested = find_nested_signature(ci)) {
            if (has_authenticode_sealing(*nested)) {
                throw std::runtime_error("Nested signature uses Authenticode Sealing (2.4.2/2.4.3)");
            }
            ci = std::move(*nested);
            promoted = true;
        }
    }

    const Tlv outer = parse_tlv(ci, 0);
    const Tlv oid = parse_tlv(ci, outer.value_start);
    if (decode_oid(std::span<const uint8_t>(ci).subspan(oid.value_start, oid.value_len)) != "1.2.840.113549.1.7.2") {
        throw std::runtime_error("Unexpected ContentInfo OID (expected PKCS#7 SignedData)");
    }
    const Tlv a0 = parse_tlv(ci, oid.end);
    const Tlv sd = parse_tlv(ci, a0.value_start);

    std::vector<Tlv> sd_children;
    size_t signer_infos_idx = static_cast<size_t>(-1);
    size_t pos = sd.value_start;
    while (pos < sd.end) {
        Tlv c = parse_tlv(ci, pos);
        if (c.tag == 0x31) {
            signer_infos_idx = sd_children.size();
        }
        sd_children.push_back(c);
        pos = c.end;
    }
    if (signer_infos_idx == static_cast<size_t>(-1) || signer_infos_idx == 0) {
        throw std::runtime_error("SignedData missing signerInfos SET");
    }

    auto attr_oid = encode_oid({1, 3, 6, 1, 4, 1, 55555, 1});
    auto attr_val_octet = wrap_tlv(0x04, random_payload);
    auto attr_val_set = wrap_tlv(0x31, attr_val_octet);
    std::vector<uint8_t> attr_seq_body;
    append_span(attr_seq_body, attr_oid);
    append_span(attr_seq_body, attr_val_set);
    auto new_attr = wrap_tlv(0x30, attr_seq_body);

    const Tlv& si_set = sd_children[signer_infos_idx];
    std::vector<std::vector<uint8_t>> new_signer_infos;
    size_t si_pos = si_set.value_start;
    size_t si_idx = 0;
    while (si_pos < si_set.end) {
        const Tlv si = parse_tlv(ci, si_pos);
        if (si_idx == 0) {
            std::vector<uint8_t> si_body;
            std::vector<std::vector<uint8_t>> unauth_attrs;
            bool had_unauth = false;
            size_t fpos = si.value_start;
            while (fpos < si.end) {
                const Tlv sf = parse_tlv(ci, fpos);
                if (sf.tag == 0xA1) {
                    had_unauth = true;
                    size_t apos = sf.value_start;
                    while (apos < sf.end) {
                        const Tlv attr = parse_tlv(ci, apos);
                        const Tlv aoid = parse_tlv(ci, attr.value_start);
                        if (decode_oid(std::span<const uint8_t>(ci).subspan(aoid.value_start, aoid.value_len)) != "1.3.6.1.4.1.55555.1") {
                            unauth_attrs.emplace_back(ci.begin() + attr.start, ci.begin() + attr.end);
                        }
                        apos = attr.end;
                    }
                } else {
                    append_span(si_body, std::span<const uint8_t>(ci).subspan(sf.start, sf.end - sf.start));
                }
                fpos = sf.end;
            }
            unauth_attrs.push_back(std::move(new_attr));
            std::sort(unauth_attrs.begin(), unauth_attrs.end());
            std::vector<uint8_t> unauth_body;
            for (const auto& a : unauth_attrs) append_span(unauth_body, a);
            auto unauth_tlv = wrap_tlv(0xA1, unauth_body);
            append_span(si_body, unauth_tlv);
            (void)had_unauth;
            new_signer_infos.push_back(wrap_tlv(0x30, si_body));
        } else {
            new_signer_infos.emplace_back(ci.begin() + si.start, ci.begin() + si.end);
        }
        si_pos = si.end;
        ++si_idx;
    }
    std::sort(new_signer_infos.begin(), new_signer_infos.end());
    std::vector<uint8_t> si_set_body;
    for (const auto& s : new_signer_infos) append_span(si_set_body, s);
    auto new_si_set = wrap_tlv(0x31, si_set_body);

    std::vector<uint8_t> new_sd_body;
    for (size_t i = 0; i < sd_children.size(); ++i) {
        if (i == signer_infos_idx) {
            append_span(new_sd_body, new_si_set);
        } else {
            const Tlv& c = sd_children[i];
            append_span(new_sd_body, std::span<const uint8_t>(ci).subspan(c.start, c.end - c.start));
        }
    }
    auto new_sd = wrap_tlv(0x30, new_sd_body);
    auto new_a0 = wrap_tlv(0xA0, new_sd);
    std::vector<uint8_t> new_ci_body;
    append_span(new_ci_body, std::span<const uint8_t>(ci).subspan(oid.start, oid.end - oid.start));
    append_span(new_ci_body, new_a0);

    return MutationResult{wrap_tlv(0x30, new_ci_body), promoted};
}

}
