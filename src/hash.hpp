#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

namespace vz {

using Digest = std::array<uint8_t, 32>;
using Bytes = std::span<const uint8_t>;

enum class Kernel { portable, aes, aes_avx, vaes256, vaes512, vaes512_avx,
                    journal, interleave2, vpcl256, vaes_vpcl256, vaes_vpcl512 };
inline constexpr std::array kernels{Kernel::portable, Kernel::aes, Kernel::aes_avx,
    Kernel::vaes256, Kernel::vaes512, Kernel::vaes512_avx, Kernel::journal,
    Kernel::interleave2, Kernel::vpcl256, Kernel::vaes_vpcl256, Kernel::vaes_vpcl512};
struct Cpu {
    bool aes, avx2, vaes, vpclmul, avx512;
    unsigned amd_family;
};
Cpu cpu_features();
bool supported(Kernel kernel);
Kernel automatic_kernel();
std::string_view kernel_name(Kernel kernel);
void init_hash();
Digest reference_hash(Bytes message);
void hash_self_test();
struct HashLane;

// One scratchpad per worker. The prepared prefix ends on a Haraka block
// boundary immediately before the 15-byte mutable solution tail.
class Hasher {
public:
    explicit Hasher(Kernel kernel);
    ~Hasher();
    void prepare(Bytes prefix, Bytes tail_prefix);
    Digest hash(uint64_t nonce);
    unsigned width() const { return width_; }
    bool batched() const { return bool(batch_); }
    void hash_batch(uint64_t nonce, std::array<Digest, 4>& digests);

private:
    using Haraka = void (*)(uint8_t*, const uint8_t*);
    using Final = void (*)(uint8_t*, const uint8_t*, const void*);
    using ClHash = uint64_t (*)(void*, const uint8_t*, void*);
    Haraka compress_, expand_;
    Final finalize_;
    ClHash clhash_;
    using Batch = void (*)(HashLane*, const uint8_t*, uint64_t, std::array<Digest, 4>&, Final);
    Batch batch_ = nullptr;
    unsigned width_ = 1;
    std::unique_ptr<HashLane[]> lanes_;
    alignas(64) std::array<uint8_t, 64> initial_{}, state_{};
    alignas(64) std::array<uint8_t, 8832> key_{};
    alignas(64) std::array<uint8_t, 8192> pristine_{};
};

} // namespace vz
