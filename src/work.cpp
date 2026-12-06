#include "work.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <fstream>
#include <map>
#include <random>
#include <set>
#include <stdexcept>
#include <thread>

#include <boost/multiprecision/cpp_int.hpp>
#include <pthread.h>
#include <sched.h>

namespace vz {
namespace {

constexpr std::size_t nonce_offset = 108;
constexpr std::size_t time_offset = 100;
constexpr std::size_t solution_offset = header_size + compact_size;
constexpr std::size_t range_size = 1024;
static_assert(range_size % 4 == 0);
constexpr std::size_t queue_limit = 256;

void copy_field(const Json& param, std::span<uint8_t> to) {
    const auto& field = param.get_ref<const std::string&>();
    if (field.size() != to.size() * 2) throw std::runtime_error("invalid notify field length");
    const auto bytes = unhex(field);
    std::copy(bytes.begin(), bytes.end(), to.begin());
}

uint64_t nonce_seed() {
    std::random_device entropy;
    return (uint64_t(entropy()) << 32) | entropy();
}

} // namespace

std::string hex(Bytes bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result(bytes.size() * 2, '0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        result[2 * i] = digits[bytes[i] >> 4];
        result[2 * i + 1] = digits[bytes[i] & 15];
    }
    return result;
}

std::vector<uint8_t> unhex(std::string_view text) {
    auto digit = [](char value) -> unsigned {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        throw std::runtime_error("invalid hex digit");
    };
    if (text.size() % 2) throw std::runtime_error("odd hex length");
    std::vector<uint8_t> bytes(text.size() / 2);
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<uint8_t>(digit(text[i * 2]) * 16 + digit(text[i * 2 + 1]));
    return bytes;
}

Digest parse_target(std::string_view text) {
    if (text.size() != 64) throw std::runtime_error("invalid target length");
    const auto bytes = unhex(text);
    Digest target;
    std::reverse_copy(bytes.begin(), bytes.end(), target.begin());
    if (target == Digest{}) throw std::runtime_error("zero target");
    return target;
}

Digest difficulty_target(double difficulty, const Digest& diff1) {
    using boost::multiprecision::cpp_int;
    if (!std::isfinite(difficulty) || difficulty <= 0) throw std::runtime_error("invalid difficulty");
    // Divide the pool's diff-1 target by the exact binary value of the JSON
    // number. frexp's mantissa is exactly representable at this scale.
    int exp;
    const auto mantissa = static_cast<uint64_t>(std::ldexp(std::frexp(difficulty, &exp), 53));
    cpp_int full = 0;
    for (auto byte = diff1.rbegin(); byte != diff1.rend(); ++byte) {
        full <<= 8;
        full |= *byte;
    }
    if (exp <= 53) full <<= 53 - exp;
    else full >>= exp - 53;
    full /= mantissa;
    const cpp_int max_target = (cpp_int(1) << 256) - 1;
    if (full > max_target) full = max_target;
    if (full == 0) throw std::runtime_error("difficulty yields a zero target");
    Digest target;
    for (auto& byte : target) {
        byte = static_cast<uint8_t>(full & 255);
        full >>= 8;
    }
    return target;
}

double expected_hashes(const Digest& target) {
    double value = 0;
    for (auto i = target.rbegin(); i != target.rend(); ++i) value = 256 * value + *i;
    return std::ldexp(1.0, 256) / (value + 1);
}

bool meets_target(const Digest& hash, const Digest& target) {
    for (std::size_t end = hash.size(); end != 0; end -= 8) {
        uint64_t lhs, rhs;
        std::memcpy(&lhs, hash.data() + end - 8, 8);
        std::memcpy(&rhs, target.data() + end - 8, 8);
        if (lhs != rhs) return lhs < rhs;
    }
    return true;
}

Job parse_job(const Json& params, Bytes extranonce1, const Digest& target, uint64_t epoch) {
    if (!params.is_array() || params.size() < 9 || !params[7].is_boolean())
        throw std::runtime_error("invalid Verus notify");
    if (extranonce1.size() > 32) throw std::runtime_error("invalid nonce prefix length");
    Job job;
    job.id = params[0].get<std::string>();
    if (job.id.empty() || job.id.size() > 256) throw std::runtime_error("invalid job ID");
    job.epoch = epoch;
    job.extranonce1_size = extranonce1.size();
    job.target = target;
    auto wire = std::span(job.wire);
    copy_field(params[1], wire.subspan(0, 4));
    copy_field(params[2], wire.subspan(4, 32));
    copy_field(params[3], wire.subspan(36, 32));
    copy_field(params[4], wire.subspan(68, 32));
    copy_field(params[5], wire.subspan(time_offset, 4));
    copy_field(params[6], wire.subspan(104, 4));
    std::copy(extranonce1.begin(), extranonce1.end(), wire.begin() + nonce_offset);
    wire[140] = 0xfd;
    wire[141] = 0x40;
    wire[142] = 0x05;

    const auto& solution_hex = params[8].get_ref<const std::string&>();
    if (solution_hex.size() < 16 || solution_hex.size() > 2 * solution_size)
        throw std::runtime_error("invalid solution length");
    const auto solution = unhex(solution_hex);
    std::copy(solution.begin(), solution.end(), wire.begin() + solution_offset);
    uint32_t version;
    std::memcpy(&version, solution.data(), sizeof(version));
    if (version != 9) throw std::runtime_error("unsupported solution version " + std::to_string(version));
    if (solution[5] && 72 + 52 * std::size_t(solution[5]) > std::min(solution.size(), mutable_tail - solution_offset))
        throw std::runtime_error("truncated PBaaS solution headers");

    std::copy_n(wire.begin(), mutable_tail, job.prefix.begin());
    if (solution[5]) {
        // PBaaS PoW omits the chain-specific fields. Submissions still carry
        // the pool's original solution header and subscription nonce.
        std::fill_n(job.prefix.begin() + 4, 96, 0);
        std::fill_n(job.prefix.begin() + 104, 36, 0);
        std::fill_n(job.prefix.begin() + solution_offset + 8, 64, 0);
        std::copy_n(wire.begin() + nonce_offset, job.tail_prefix.size(), job.tail_prefix.begin());
    }
    return job;
}

Job benchmark_job() {
    std::array<uint8_t, 125> solution{};
    solution[0] = 9;
    solution[5] = 1;
    const auto zeros = std::string(64, '0');
    const Json notification = {"bench", "04000100", zeros, zeros, zeros,
                               "01020304", "ffff001d", true, hex(solution)};
    constexpr std::array<uint8_t, 4> prefix{0x12, 0x34, 0x56, 0x78};
    Digest target{};
    return parse_job(notification, prefix, target, 0);
}

Json submission(const Share& share, const std::string& username) {
    const auto& job = *share.job;
    auto wire = job.wire;
    std::copy(job.tail_prefix.begin(), job.tail_prefix.end(), wire.begin() + mutable_tail);
    std::memcpy(wire.data() + mutable_tail + job.tail_prefix.size(), &share.nonce, 8);
    return Json::array({username, job.id, hex(Bytes(wire).subspan(time_offset, 4)),
        hex(Bytes(wire).subspan(nonce_offset + job.extranonce1_size, 32 - job.extranonce1_size)),
        hex(Bytes(wire).subspan(header_size))});
}

State::State(std::size_t count) : nonce_cursor(nonce_seed()), workers(count) {}

void State::queue(Share share) {
    std::lock_guard lock(queue_mutex_);
    if (shares_.size() >= queue_limit) {
        ++queue_dropped;
        return;
    }
    shares_.push_back(std::move(share));
}

std::deque<Share> State::take_shares() {
    std::lock_guard lock(queue_mutex_);
    std::deque<Share> result;
    result.swap(shares_);
    return result;
}

void State::drop_queued() {
    stale_local.fetch_add(take_shares().size(), std::memory_order_relaxed);
}

uint64_t State::total_hashes() const {
    uint64_t total = 0;
    for (const auto& worker : workers) total += worker.hashes.load(std::memory_order_relaxed);
    return total;
}

void mine(State& state, std::size_t worker, Kernel kernel, int cpu, bool benchmark) {
    if (cpu >= 0) {
        cpu_set_t mask;
        CPU_ZERO(&mask);
        CPU_SET(cpu, &mask);
        if (pthread_setaffinity_np(pthread_self(), sizeof(mask), &mask) != 0)
            throw std::runtime_error("CPU affinity failed for CPU " + std::to_string(cpu));
    }
    Hasher hasher(kernel);
    const auto width = hasher.width();
    std::shared_ptr<const Job> prepared;
    auto& count = state.workers[worker].hashes;
    while (!state.stop.load(std::memory_order_relaxed)) {
        const auto next = state.job.load(std::memory_order_acquire);
        if (!next) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }
        if (next != prepared) {
            hasher.prepare(next->prefix, next->tail_prefix);
            prepared = next;
        }
        // One monotonic allocator for the process. It never resets on notify,
        // target changes, failover, or subscription renewals.
        const uint64_t start = state.nonce_cursor.fetch_add(range_size, std::memory_order_relaxed);
        if (hasher.batched()) {
            std::array<Digest, 4> digests;
            for (std::size_t i = 0; i < range_size; i += width) {
                hasher.hash_batch(start + i, digests);
                if (benchmark) continue;
                for (unsigned lane = 0; lane < width; ++lane) {
                    if (meets_target(digests[lane], next->target))
                        state.queue({next, start + i + lane, digests[lane]});
                }
            }
        } else {
            for (std::size_t i = 0; i < range_size; ++i) {
                const uint64_t nonce = start + i;
                const auto digest = hasher.hash(nonce);
                if (!benchmark && meets_target(digest, next->target)) state.queue({next, nonce, digest});
            }
        }
        count.fetch_add(range_size, std::memory_order_relaxed);
    }
}

std::vector<int> available_cpus(Placement placement) {
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(0, sizeof(mask), &mask) != 0) throw std::runtime_error("sched_getaffinity failed");
    struct Domain { std::vector<int> primary, siblings; };
    std::vector<Domain> domains;
    std::map<std::string, std::size_t> domain_indices;
    std::set<std::string> sibling_groups;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &mask)) continue;
        const std::string path = "/sys/devices/system/cpu/cpu" + std::to_string(cpu);
        std::string group, shared_cache, level;
        std::ifstream siblings(path + "/topology/thread_siblings_list");
        if (!std::getline(siblings, group) || group.empty()) group = std::to_string(cpu);
        if (placement == Placement::spread) {
            // Zen exposes its last-level cache as cache index 3. Verify the
            // published level and use one group if sysfs lacks that entry.
            std::ifstream(path + "/cache/index3/level") >> level;
            if (level == "3") std::ifstream(path + "/cache/index3/shared_cpu_list") >> shared_cache;
        }
        const auto [id, new_domain] = domain_indices.try_emplace(std::move(shared_cache), domains.size());
        if (new_domain) domains.emplace_back();
        auto& domain = domains[id->second];
        (sibling_groups.insert(std::move(group)).second ? domain.primary : domain.siblings).push_back(cpu);
    }

    std::vector<int> ordered;
    const auto append = [&](const auto select) {
        for (std::size_t i = 0;; ++i) {
            const auto before = ordered.size();
            for (const auto& domain : domains) {
                const auto& cpus = domain.*select;
                if (i < cpus.size()) ordered.push_back(cpus[i]);
            }
            if (before == ordered.size()) break;
        }
    };
    append(&Domain::primary);
    append(&Domain::siblings);
    return ordered;
}

std::string cpu_name() {
    std::ifstream input("/proc/cpuinfo");
    for (std::string line; std::getline(input, line);) {
        if (line.starts_with("model name")) {
            const auto first = line.find_first_not_of(" \t", line.find(':') + 1);
            if (first != std::string::npos) return line.substr(first);
        }
    }
    return "x86-64";
}

} // namespace vz
