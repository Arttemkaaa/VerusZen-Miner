#pragma once

#include "hash.hpp"
#include <immintrin.h>

namespace vz {

// Each lane owns a dynamic key. Saving both original values before a round
// and replaying the journal backwards restores the key, even when slots alias.
struct alignas(64) HashLane {
    __m128i key[552];
    __m128i before[32][2];
    uint32_t slots[32];
    alignas(64) uint8_t message[64];
    __m128i input[4], squares[4], pxor[4], qxor[4];
    __m128i accumulator;
};

using LaneResults = std::array<Digest, 4>;
using KeyedHaraka = void (*)(uint8_t*, const uint8_t*, const void*);
using ParallelHash = void (*)(HashLane*, const uint8_t*, uint64_t, LaneResults&, KeyedHaraka);

void parallel_one(HashLane*, const uint8_t*, uint64_t, LaneResults&, KeyedHaraka);
void parallel_two(HashLane*, const uint8_t*, uint64_t, LaneResults&, KeyedHaraka);
void parallel_vpcl256(HashLane*, const uint8_t*, uint64_t, LaneResults&, KeyedHaraka);
void parallel_vaes256(HashLane*, const uint8_t*, uint64_t, LaneResults&, KeyedHaraka);
void parallel_vaes512(HashLane*, const uint8_t*, uint64_t, LaneResults&, KeyedHaraka);

} // namespace vz
