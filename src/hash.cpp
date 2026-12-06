#include "hash.hpp"
#include "hash_parallel.hpp"

#include "crypto/verus_hash.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <random>
#include <stdexcept>
#include <vector>

extern "C" uint64_t vz_vex_clhash_sv2_3(void*, const unsigned char*, uint64_t, __m128i**);

namespace vz {
namespace {

constexpr std::size_t state_prefix_size = 32;
constexpr std::size_t tail_size = 15;
constexpr std::size_t mutation_count = 64;
constexpr uint64_t key_mask = 8191;
constexpr uint64_t lanes_mask = key_mask / 16;

void portable_final(uint8_t* out, const uint8_t* in, const void* key) {
    haraka512_port_keyed(out, in, static_cast<const u128*>(key));
}

void aes_final(uint8_t* out, const uint8_t* in, const void* key) {
    haraka512_keyed(out, in, static_cast<const u128*>(key));
}

// Haraka-512's four AES lanes have consecutive round keys. VAES-512
// applies each round to all lanes at once and MIX4 is one dword permutation.
__attribute__((target("avx512f,vaes")))
void vaes512_final(uint8_t* out, const uint8_t* in, const void* key) {
    const auto* bytes = static_cast<const uint8_t*>(key);
    const auto message = _mm512_loadu_si512(in);
    const auto mix = _mm512_setr_epi32(3, 11, 7, 15, 8, 0, 12, 4, 9, 1, 13, 5, 2, 10, 6, 14);
    auto state = message;
    for (int round = 0; round < 5; ++round) {
        state = _mm512_aesenc_epi128(state, _mm512_loadu_si512(bytes + 128 * round));
        state = _mm512_aesenc_epi128(state, _mm512_loadu_si512(bytes + 128 * round + 64));
        state = _mm512_permutexvar_epi32(mix, state);
    }
    const auto result = _mm512_xor_si512(state, message);
    const auto select = _mm512_setr_epi64(1, 3, 4, 6, 0, 0, 0, 0);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out),
                       _mm512_castsi512_si256(_mm512_permutexvar_epi64(select, result)));
}

__attribute__((target("avx2,vaes")))
void vaes256_final(uint8_t* out, const uint8_t* in, const void* key) {
    const auto* bytes = static_cast<const __m256i*>(key);
    const auto m01 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in));
    const auto m23 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + 32));
    auto s01 = m01;
    auto s23 = m23;
    const auto low = _mm256_setr_epi32(1, 0, 5, 4, 3, 2, 7, 6);
    const auto high = _mm256_setr_epi32(2, 3, 6, 7, 0, 1, 4, 5);
    for (int round = 0; round < 5; ++round) {
        s01 = _mm256_aesenc_epi128(s01, _mm256_loadu_si256(bytes + 4 * round));
        s23 = _mm256_aesenc_epi128(s23, _mm256_loadu_si256(bytes + 4 * round + 1));
        s01 = _mm256_aesenc_epi128(s01, _mm256_loadu_si256(bytes + 4 * round + 2));
        s23 = _mm256_aesenc_epi128(s23, _mm256_loadu_si256(bytes + 4 * round + 3));
        const auto odd = _mm256_permutevar8x32_epi32(_mm256_unpacklo_epi32(s01, s23), low);
        const auto even = _mm256_permutevar8x32_epi32(_mm256_unpackhi_epi32(s01, s23), high);
        s01 = _mm256_permute2x128_si256(even, odd, 0x20);
        s23 = _mm256_permute2x128_si256(odd, even, 0x31);
    }
    const auto r01 = _mm256_xor_si256(s01, m01);
    const auto r23 = _mm256_xor_si256(s23, m23);
    const auto lo = _mm_unpackhi_epi64(_mm256_castsi256_si128(r01), _mm256_extracti128_si256(r01, 1));
    const auto hi = _mm_unpacklo_epi64(_mm256_castsi256_si128(r23), _mm256_extracti128_si256(r23, 1));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out), _mm256_set_m128i(hi, lo));
}

uint64_t portable_clhash(void* key, const uint8_t* in, void* scratch) {
    return verusclhash_sv2_3_port(key, in, key_mask, static_cast<__m128i**>(scratch));
}

uint64_t aes_clhash(void* key, const uint8_t* in, void* scratch) {
    return verusclhash_sv2_3(key, in, key_mask, static_cast<__m128i**>(scratch));
}

uint64_t vex_clhash(void* key, const uint8_t* in, void* scratch) {
    return vz_vex_clhash_sv2_3(key, in, key_mask, static_cast<__m128i**>(scratch));
}

} // namespace

Cpu cpu_features() {
    unsigned eax, ebx, ecx, edx;
    if (!__get_cpuid(0, &eax, &ebx, &ecx, &edx)) return {};
    const bool amd = ebx == 0x68747541 && edx == 0x69746e65 && ecx == 0x444d4163; // AuthenticAMD
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return {};

    unsigned family = (eax >> 8) & 15;
    if (family == 15) family += (eax >> 20) & 255;
    constexpr unsigned aes_flags = bit_AES | bit_PCLMUL | bit_SSSE3 | bit_SSE4_1;
    constexpr unsigned xsave_flags = bit_OSXSAVE | bit_AVX;
    Cpu cpu{.aes = (ecx & aes_flags) == aes_flags, .avx2 = false, .vaes = false,
            .vpclmul = false, .avx512 = false, .amd_family = amd ? family : 0};
    if ((ecx & xsave_flags) != xsave_flags) return cpu;

    unsigned xcr0, high;
    asm volatile("xgetbv" : "=a"(xcr0), "=d"(high) : "c"(0));
    if ((xcr0 & 6) != 6 || !__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return cpu;
    cpu.avx2 = ebx & bit_AVX2;
    cpu.vaes = ecx & (1u << 9);
    cpu.vpclmul = ecx & (1u << 10);
    cpu.avx512 = (xcr0 & 0xe6) == 0xe6 && (ebx & bit_AVX512F);
    return cpu;
}

bool supported(Kernel kernel) {
    const auto cpu = cpu_features();
    switch (kernel) {
    case Kernel::portable: return true;
    case Kernel::aes: return cpu.aes;
    case Kernel::aes_avx: return cpu.aes && cpu.avx2;
    case Kernel::journal:
    case Kernel::interleave2: return cpu.aes && cpu.avx2;
    case Kernel::vpcl256: return cpu.aes && cpu.avx2 && cpu.vpclmul;
    case Kernel::vaes_vpcl256: return cpu.aes && cpu.avx2 && cpu.vpclmul && cpu.vaes;
    case Kernel::vaes_vpcl512: return cpu.aes && cpu.avx2 && cpu.vpclmul && cpu.vaes && cpu.avx512;
    case Kernel::vaes256: return cpu.aes && cpu.avx2 && cpu.vaes;
    case Kernel::vaes512: return cpu.aes && cpu.avx2 && cpu.vaes && cpu.avx512;
    case Kernel::vaes512_avx: return cpu.aes && cpu.avx2 && cpu.vaes && cpu.avx512;
    }
    return false;
}

Kernel automatic_kernel() {
    // The Zen 5 dual-lane path is selected from measurements on that family.
    if (cpu_features().amd_family == 0x1a && supported(Kernel::interleave2)) return Kernel::interleave2;
    if (supported(Kernel::aes_avx)) return Kernel::aes_avx;
    if (supported(Kernel::aes)) return Kernel::aes;
    return Kernel::portable;
}

std::string_view kernel_name(Kernel kernel) {
    switch (kernel) {
    case Kernel::portable: return "portable";
    case Kernel::aes: return "aes";
    case Kernel::aes_avx: return "aes-avx";
    case Kernel::vaes256: return "vaes256";
    case Kernel::vaes512: return "vaes512";
    case Kernel::vaes512_avx: return "vaes512-avx";
    case Kernel::journal: return "journal";
    case Kernel::interleave2: return "interleave2";
    case Kernel::vpcl256: return "vpcl256";
    case Kernel::vaes_vpcl256: return "vaes-vpcl256";
    case Kernel::vaes_vpcl512: return "vaes-vpcl512";
    }
    throw std::logic_error("unknown kernel");
}

void init_hash() {
    // The independent streaming reference always uses portable operations.
    ForceCPUVerusOptimized(false);
    CVerusHashV2::init();
    if (cpu_features().aes) load_constants();
}

Digest reference_hash(Bytes message) {
    thread_local CVerusHashV2 reference(SOLUTION_VERUSHHASH_V2_3);
    alignas(16) Digest digest;
    reference.Reset().Write(message.data(), message.size()).Finalize2b(digest.data());
    return digest;
}

Hasher::Hasher(Kernel kernel) {
    if (!supported(kernel)) throw std::invalid_argument("kernel unavailable on this CPU/OS");
    const auto native = kernel != Kernel::portable;
    compress_ = native ? haraka512 : haraka512_port;
    expand_ = native ? haraka256 : haraka256_port;
    clhash_ = native ? aes_clhash : portable_clhash;
    finalize_ = aes_final;
    switch (kernel) {
    case Kernel::portable: finalize_ = portable_final; break;
    case Kernel::aes: finalize_ = aes_final; break;
    case Kernel::aes_avx: finalize_ = aes_final; clhash_ = vex_clhash; break;
    case Kernel::vaes256: finalize_ = vaes256_final; break;
    case Kernel::vaes512: finalize_ = vaes512_final; break;
    case Kernel::vaes512_avx: finalize_ = vaes512_final; clhash_ = vex_clhash; break;
    case Kernel::journal: batch_ = parallel_one; break;
    case Kernel::interleave2: batch_ = parallel_two; width_ = 2; break;
    case Kernel::vpcl256: batch_ = parallel_vpcl256; width_ = 2; break;
    case Kernel::vaes_vpcl256: batch_ = parallel_vaes256; width_ = 2; finalize_ = vaes256_final; break;
    case Kernel::vaes_vpcl512: batch_ = parallel_vaes512; width_ = 4; finalize_ = vaes512_final; break;
    }
    if (batch_) lanes_ = std::make_unique_for_overwrite<HashLane[]>(width_);
}

Hasher::~Hasher() = default;

void Hasher::prepare(Bytes prefix, Bytes tail_prefix) {
    if (prefix.size() % state_prefix_size || tail_prefix.size() != tail_size - sizeof(uint64_t))
        throw std::invalid_argument("invalid Haraka prefix or solution tail");
    initial_.fill(0);
    for (std::size_t offset = 0; offset < prefix.size(); offset += state_prefix_size) {
        std::memcpy(initial_.data() + 32, prefix.data() + offset, 32);
        compress_(state_.data(), initial_.data());
        std::memcpy(initial_.data(), state_.data(), 32);
    }
    std::copy(tail_prefix.begin(), tail_prefix.end(), initial_.begin() + 32);
    std::copy_n(initial_.begin(), 16, initial_.begin() + 32 + tail_size);
    initial_.back() = initial_[0];
    const uint8_t* seed = initial_.data();
    for (std::size_t offset = 0; offset < key_.size(); offset += 32) {
        expand_(key_.data() + offset, seed);
        seed = key_.data() + offset;
    }
    if (batch_) {
        static_assert(sizeof(HashLane::key) == sizeof(key_));
        for (unsigned i = 0; i < width_; ++i) std::memcpy(lanes_[i].key, key_.data(), key_.size());
    } else {
        std::copy_n(key_.begin(), pristine_.size(), pristine_.begin());
    }
}

void Hasher::hash_batch(uint64_t nonce, LaneResults& digests) {
    batch_(lanes_.get(), initial_.data(), nonce, digests, finalize_);
}

Digest Hasher::hash(uint64_t nonce) {
    std::memcpy(state_.data(), initial_.data(), initial_.size());
    std::memcpy(state_.data() + 32 + tail_size - sizeof(nonce), &nonce, sizeof(nonce));
    __m128i* mutated[mutation_count + 1];
    const auto intermediate = clhash_(key_.data(), state_.data(), mutated);
    auto* fill = state_.data() + 32 + tail_size;
    std::memcpy(fill, &intermediate, 8);
    std::memcpy(fill + 8, &intermediate, 8);
    fill[16] = static_cast<uint8_t>(intermediate);

    alignas(16) Digest digest;
    finalize_(digest.data(), state_.data(), key_.data() + 16 * (intermediate & lanes_mask));
    for (std::size_t i = 0; i < mutation_count; ++i) {
        auto* slot = reinterpret_cast<uint8_t*>(mutated[i]);
        std::memcpy(slot, pristine_.data() + (slot - key_.data()), 16);
    }
    return digest;
}

void hash_self_test() {
    std::array<uint8_t, 320> sample;
    for (std::size_t i = 0; i < sample.size(); ++i) sample[i] = static_cast<uint8_t>(i * 17 + 3);
    std::fill_n(sample.begin() + 143, 4, 0);
    sample[143] = 9;
    sample[148] = 0;
    // Published VerusCoin/verushash-node test.js vector, in digest byte order.
    constexpr Digest expected = {0xfa, 0x3b, 0x32, 0x3f, 0xb2, 0x17, 0x41, 0xf4,
        0x79, 0x30, 0x27, 0xe8, 0xfc, 0x72, 0xdd, 0xc6, 0xdc, 0xde, 0x6c, 0xdb,
        0x77, 0xf0, 0xb6, 0x8d, 0x8d, 0x9d, 0xec, 0xf3, 0xa6, 0x04, 0x78, 0x93};
    if (reference_hash(sample) != expected) throw std::runtime_error("reference vector mismatch");
    const auto empty = reference_hash({});
    if (empty == Digest{} || empty != reference_hash({})) throw std::runtime_error("empty hash mismatch");

    std::mt19937_64 random(23);
    for (Kernel kernel : kernels) {
        if (!supported(kernel)) continue;
        Hasher hasher(kernel);
        for (const std::size_t size : {15, 47, 79, 335, 1487}) {
            std::vector<uint8_t> message(size);
            for (auto& byte : message) byte = static_cast<uint8_t>(random());
            const auto prefix = size - tail_size;
            hasher.prepare(Bytes(message).first(prefix), Bytes(message).subspan(prefix, 7));
            for (int i = 0; i < (hasher.batched() ? 256 : 64); ++i) {
                const uint64_t nonce = i < 2 ? (i == 0 ? 0 : UINT64_MAX) : random();
                LaneResults digests;
                if (hasher.batched()) hasher.hash_batch(nonce, digests);
                else digests[0] = hasher.hash(nonce);
                for (unsigned lane = 0; lane < hasher.width(); ++lane) {
                    const auto counter = nonce + lane;
                    std::memcpy(message.data() + size - 8, &counter, 8);
                    if (digests[lane] != reference_hash(message))
                        throw std::runtime_error("reference mismatch in " + std::string(kernel_name(kernel)));
                }
            }
        }
    }
}

} // namespace vz
