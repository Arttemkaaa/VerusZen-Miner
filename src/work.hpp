#pragma once

#include "hash.hpp"

#include <atomic>
#include <chrono>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace vz {

using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
constexpr std::size_t header_size = 140;
constexpr std::size_t solution_size = 1344;
constexpr std::size_t compact_size = 3;
constexpr std::size_t message_size = header_size + compact_size + solution_size;
constexpr std::size_t mutable_tail = message_size - 15;

std::string hex(Bytes bytes);
std::vector<uint8_t> unhex(std::string_view text);
Digest parse_target(std::string_view text);
Digest difficulty_target(double difficulty, const Digest& diff1);
double expected_hashes(const Digest& target);
bool meets_target(const Digest& hash, const Digest& target);

struct Job {
    std::string id;
    uint64_t epoch = 0;
    std::size_t extranonce1_size = 0;
    std::array<uint8_t, message_size> wire{};
    std::array<uint8_t, mutable_tail> prefix{};
    std::array<uint8_t, 7> tail_prefix{};
    Digest target{};
};

Job parse_job(const Json& params, Bytes extranonce1, const Digest& target, uint64_t epoch);
Job benchmark_job();

struct Share {
    std::shared_ptr<const Job> job;
    uint64_t nonce;
    Digest hash;
};
Json submission(const Share& share, const std::string& username);

struct alignas(64) WorkerCount {
    std::atomic<uint64_t> hashes{0};
};

struct State {
    explicit State(std::size_t workers);
    void queue(Share share);
    std::deque<Share> take_shares();
    void drop_queued();
    uint64_t total_hashes() const;

    std::atomic<bool> stop{false};
    std::atomic<std::shared_ptr<const Job>> job;
    std::atomic<uint64_t> nonce_cursor;
    std::vector<WorkerCount> workers;
    const Clock::time_point started = Clock::now();
    std::atomic<uint64_t> accepted{0}, rejected{0}, stale{0}, duplicate{0};
    std::atomic<uint64_t> stale_local{0}, queue_dropped{0}, unconfirmed{0};
    std::atomic<double> rtt_ms{0}, accepted_work{0};
    std::atomic<int> pool_index{-1};
    std::atomic<unsigned> connections{0};

private:
    std::mutex queue_mutex_;
    std::deque<Share> shares_;
};

void mine(State& state, std::size_t worker, Kernel kernel, int cpu, bool benchmark);
enum class Placement { spread, compact };
std::vector<int> available_cpus(Placement placement);
std::string cpu_name();

} // namespace vz
