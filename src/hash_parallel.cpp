// VerusHash 2.3 round derived from VerusCoin v1.3.0's verus_clhash.cpp.
// Copyright (c) 2018 Michael Toutonghi. Original CLHash by Daniel Lemire
// and Owen Kaser (2017–2018). Distributed under Apache-2.0.
// VerusZen changes: mutation journal, interleaved rounds, and vector batch kernels.
#include "hash_parallel.hpp"

#include <cstring>

namespace vz {
namespace {

using V = __m128i;

inline V square(V x) { return _mm_clmulepi64_si128(x, x, 0x10); }
inline V mutate(V x, V acc) { return x ^ _mm_mulhrs_epi16(acc, x); }

struct AesPair {
    V a, b;
    void two(const V* key) {
        a = _mm_aesenc_si128(_mm_aesenc_si128(a, key[0]), key[2]);
        b = _mm_aesenc_si128(_mm_aesenc_si128(b, key[1]), key[3]);
        const V low = _mm_unpacklo_epi32(a, b);
        b = _mm_unpackhi_epi32(a, b);
        a = low;
    }
    V combined() const { return a ^ b; }
};

__attribute__((target("vaes,avx2")))
V wide_aes(V a, V b, const V* key, int pairs) {
    auto lanes = _mm256_set_m128i(b, a);
    const auto mix = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
    for (int i = 0; i < pairs; ++i) {
        auto* wide_key = reinterpret_cast<const __m256i*>(key + i * 4);
        lanes = _mm256_aesenc_epi128(lanes, _mm256_loadu_si256(wide_key));
        lanes = _mm256_aesenc_epi128(lanes, _mm256_loadu_si256(wide_key + 1));
        lanes = _mm256_permutevar8x32_epi32(lanes, mix);
    }
    return _mm256_castsi256_si128(lanes) ^ _mm256_extracti128_si256(lanes, 1);
}

template<bool Wide, int Pairs>
inline V aes_mix(V a, V b, const V* key) {
    if constexpr (Wide) return wide_aes(a, b, key, Pairs);
    else {
        AesPair pair{a, b};
        for (int i = 0; i < Pairs; ++i) pair.two(key + 4 * i);
        return pair.combined();
    }
}

struct Products { V p, q; };

template<bool Wide>
inline Products step(HashLane& lane, unsigned round) {
    V acc = lane.accumulator;
    const uint64_t selector = _mm_cvtsi128_si64(acc);
    const unsigned a = (selector >> 5) & 511;
    const unsigned b = (selector >> 32) & 511;
    const unsigned i = selector & 3;
    const V p = lane.input[i], q = lane.input[i ^ 1];
    const V ka = lane.key[a], kb = lane.key[b];
    const V* key = lane.key + a;
    lane.before[round][0] = ka;
    lane.before[round][1] = kb;
    lane.slots[round] = a | (b << 9);

    V out_a, out_b;
    bool last_a;
    switch (selector & 28) {
    case 0:
        acc ^= square(kb ^ q);
        out_a = mutate(kb, acc);
        acc ^= square(ka ^ p);
        out_b = mutate(ka, acc);
        last_a = false;
        break;
    case 4:
        acc ^= square(ka ^ p) ^ lane.squares[i];
        out_b = mutate(ka, acc);
        acc ^= kb ^ q;
        out_a = mutate(kb, acc);
        last_a = true;
        break;
    case 8:
        acc ^= kb ^ p;
        out_a = mutate(kb, acc);
        acc ^= square(ka ^ q) ^ lane.squares[i ^ 1];
        out_b = mutate(ka, acc);
        last_a = false;
        break;
    case 12: {
        acc ^= ka ^ q;
        const int64_t dividend = _mm_cvtsi128_si64(acc);
        const int32_t divisor = static_cast<int32_t>(selector);
        acc ^= _mm_cvtsi32_si128(dividend % divisor);
        out_b = mutate(ka, acc);
        if (dividend & 1) {
            acc ^= square(kb ^ p) ^ lane.squares[i];
            out_a = mutate(kb, acc);
        } else {
            out_a = kb;
            acc ^= p;
        }
        last_a = true;
        break;
    }
    case 16:
        acc ^= aes_mix<Wide, 3>(q, p, key);
        out_b = mutate(ka, acc);
        out_a = kb;
        last_a = true;
        break;
    case 20: {
        unsigned rounds = selector >> 61;
        unsigned aes_offset = 0;
        const V* cursor = key;
        do {
            const V word = *cursor++;
            if ((selector >> (28 + rounds)) & 1)
                acc ^= square(word ^ (rounds & 1 ? p : q));
            else {
                acc ^= aes_mix<Wide, 1>(word, rounds & 1 ? q : p, cursor + aes_offset);
                aes_offset += 4;
            }
        } while (rounds--);
        out_b = mutate(ka, acc);
        out_a = kb;
        last_a = true;
        break;
    }
    case 24: {
        unsigned rounds = selector >> 61;
        const int32_t divisor = static_cast<int32_t>(selector);
        do {
            const V word = *key++;
            if ((selector >> (28 + rounds)) & 1) {
                out_b = word ^ (rounds & 1 ? p : q);
                acc ^= _mm_cvtsi32_si128(_mm_cvtsi128_si64(out_b) % divisor);
            } else {
                out_b = square(word ^ (rounds & 1 ? q : p));
                acc ^= _mm_mulhrs_epi16(acc, out_b);
            }
        } while (rounds--);
        out_a = kb ^ acc;
        last_a = true;
        break;
    }
    default:
        acc ^= square(p ^ kb);
        out_a = mutate(kb, acc);
        acc ^= ka ^ q;
        out_b = mutate(ka, acc);
        last_a = false;
        break;
    }
    lane.accumulator = acc;
    if (a == b) [[unlikely]] {
        // The two references name one slot. Consensus keeps the last store
        // and XORs that slot with itself in the following CLHash mix.
        lane.key[a] = last_a ? out_a : out_b;
        return {lane.pxor[i], lane.qxor[i]};
    }
    lane.key[a] = out_a;
    lane.key[b] = out_b;
    return {lane.pxor[i] ^ out_a ^ out_b, lane.qxor[i]};
}

void initialize(HashLane& lane, const uint8_t* initial, uint64_t nonce) {
    std::memcpy(lane.message, initial, 64);
    std::memcpy(lane.message + 39, &nonce, 8);
    V message[4];
    std::memcpy(message, lane.message, 64);
    lane.input[0] = message[0] ^ message[2];
    lane.input[1] = message[1] ^ message[3];
    lane.input[2] = message[2];
    lane.input[3] = message[3];
    for (unsigned i = 0; i < 4; ++i) {
        lane.squares[i] = square(lane.input[i]);
        lane.pxor[i] = lane.input[i] ^ lane.input[i ^ 3];
        lane.qxor[i] = message[i & 1] ^ lane.input[i ^ 1];
    }
    lane.accumulator = lane.key[513];
}

uint64_t reduce(V acc) {
    acc ^= _mm_cvtsi64_si128(65536); // CLMUL(1024, 64)
    const V poly = _mm_cvtsi64_si128(27);
    const V product = _mm_clmulepi64_si128(acc, poly, 0x01);
    const V table = _mm_setr_epi8(0, 27, 54, 45, 108, 119, 90, 65,
                                 -40, -61, -18, -11, -76, -81, -126, -103);
    return _mm_cvtsi128_si64(acc ^ product ^ _mm_shuffle_epi8(table, _mm_srli_si128(product, 8)));
}

void finish(HashLane& lane, Digest& digest, KeyedHaraka finalize) {
    const auto intermediate = reduce(lane.accumulator);
    std::memcpy(lane.message + 47, &intermediate, 8);
    std::memcpy(lane.message + 55, &intermediate, 8);
    lane.message[63] = static_cast<uint8_t>(intermediate);
    alignas(16) Digest aligned;
    finalize(aligned.data(), lane.message, lane.key + (intermediate & 511));
    digest = aligned;
    for (unsigned r = 32; r-- > 0;) {
        const auto slots = lane.slots[r];
        lane.key[slots & 511] = lane.before[r][0];
        lane.key[slots >> 9] = lane.before[r][1];
    }
}

template<unsigned Lanes>
void scalar(HashLane* data, const uint8_t* initial, uint64_t nonce, LaneResults& out, KeyedHaraka finalize) {
    for (unsigned i = 0; i < Lanes; ++i) initialize(data[i], initial, nonce + i);
    for (unsigned r = 0; r < 32; ++r) {
        for (unsigned i = 0; i < Lanes; ++i) {
            auto& lane = data[i];
            const auto [p, q] = step<false>(lane, r);
            const V rc = _mm_set_epi64x(-1, r + 1);
            const V px = square(p);
            lane.accumulator ^= px ^ square(q ^ px ^ rc) ^ rc;
        }
    }
    for (unsigned i = 0; i < Lanes; ++i) finish(data[i], out[i], finalize);
}

template<bool Vaes>
__attribute__((target("vpclmulqdq,avx2")))
void wide2(HashLane* data, const uint8_t* initial, uint64_t nonce, LaneResults& out, KeyedHaraka finalize) {
    for (unsigned i = 0; i < 2; ++i) initialize(data[i], initial, nonce + i);
    for (unsigned r = 0; r < 32; ++r) {
        const auto a = step<Vaes>(data[0], r);
        const auto b = step<Vaes>(data[1], r);
        const auto rc = _mm256_set_epi64x(-1, r + 1, -1, r + 1);
        const auto p = _mm256_set_m128i(b.p, a.p);
        const auto q = _mm256_set_m128i(b.q, a.q);
        const auto cp = _mm256_clmulepi64_epi128(p, p, 0x10);
        const auto second = q ^ cp ^ rc;
        const auto both = cp ^ _mm256_clmulepi64_epi128(second, second, 0x10) ^ rc;
        data[0].accumulator ^= _mm256_castsi256_si128(both);
        data[1].accumulator ^= _mm256_extracti128_si256(both, 1);
    }
    for (unsigned i = 0; i < 2; ++i) finish(data[i], out[i], finalize);
}

__attribute__((target("avx512f,vpclmulqdq")))
__m512i pack(V a, V b, V c, V d) {
    auto result = _mm512_zextsi128_si512(a);
    result = _mm512_inserti32x4(result, b, 1);
    result = _mm512_inserti32x4(result, c, 2);
    return _mm512_inserti32x4(result, d, 3);
}

} // namespace

void parallel_one(HashLane* lanes, const uint8_t* input, uint64_t nonce, LaneResults& out, KeyedHaraka f) {
    scalar<1>(lanes, input, nonce, out, f);
}

void parallel_two(HashLane* lanes, const uint8_t* input, uint64_t nonce, LaneResults& out, KeyedHaraka f) {
    scalar<2>(lanes, input, nonce, out, f);
}

void parallel_vpcl256(HashLane* lanes, const uint8_t* input, uint64_t nonce, LaneResults& out, KeyedHaraka f) {
    wide2<false>(lanes, input, nonce, out, f);
}

void parallel_vaes256(HashLane* lanes, const uint8_t* input, uint64_t nonce, LaneResults& out, KeyedHaraka f) {
    wide2<true>(lanes, input, nonce, out, f);
}

__attribute__((target("avx512f,vpclmulqdq")))
void parallel_vaes512(HashLane* data, const uint8_t* initial, uint64_t nonce, LaneResults& out, KeyedHaraka finalize) {
    for (unsigned i = 0; i < 4; ++i) initialize(data[i], initial, nonce + i);
    for (unsigned r = 0; r < 32; ++r) {
        Products parts[4];
        for (unsigned i = 0; i < 4; ++i) parts[i] = step<true>(data[i], r);
        const auto rc = _mm512_setr_epi64(r + 1, -1, r + 1, -1, r + 1, -1, r + 1, -1);
        const auto p = pack(parts[0].p, parts[1].p, parts[2].p, parts[3].p);
        const auto q = pack(parts[0].q, parts[1].q, parts[2].q, parts[3].q);
        const auto cp = _mm512_clmulepi64_epi128(p, p, 0x10);
        const auto second = q ^ cp ^ rc;
        const auto both = cp ^ _mm512_clmulepi64_epi128(second, second, 0x10) ^ rc;
        data[0].accumulator ^= _mm512_castsi512_si128(both);
        data[1].accumulator ^= _mm512_extracti32x4_epi32(both, 1);
        data[2].accumulator ^= _mm512_extracti32x4_epi32(both, 2);
        data[3].accumulator ^= _mm512_extracti32x4_epi32(both, 3);
    }
    for (unsigned i = 0; i < 4; ++i) finish(data[i], out[i], finalize);
}

} // namespace vz
