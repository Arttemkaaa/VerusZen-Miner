#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace vz {

using Digest = std::array<uint8_t, 32>;
using Bytes = std::span<const uint8_t>;

enum class Kernel { portable, aes, aes_avx, vaes256, vaes512, vaes512_avx };
struct Cpu {
    bool aes, avx2, vaes, vpclmul, avx512;
};
Cpu cpu_features();
bool supported(Kernel kernel);
Kernel automatic_kernel();
std::string_view kernel_name(Kernel kernel);
void init_hash();
Digest reference_hash(Bytes message);
void hash_self_test();

// One scratchpad per worker. The prepared prefix ends on a Haraka block
// boundary immediately before the 15-byte mutable solution tail.
class Hasher {
public:
    explicit Hasher(Kernel kernel);
    void prepare(Bytes prefix, Bytes tail_prefix);
    Digest hash(uint64_t nonce);

private:
    using Haraka = void (*)(uint8_t*, const uint8_t*);
    using Final = void (*)(uint8_t*, const uint8_t*, const void*);
    using ClHash = uint64_t (*)(void*, const uint8_t*, void*);
    Haraka compress_, expand_;
    Final finalize_;
    ClHash clhash_;
    alignas(64) std::array<uint8_t, 64> initial_{}, state_{};
    alignas(64) std::array<uint8_t, 8832> key_{};
    alignas(64) std::array<uint8_t, 8192> pristine_{};
};

} // namespace vz
