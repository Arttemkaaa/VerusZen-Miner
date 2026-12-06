#include "net.hpp"

#include <algorithm>
#include <charconv>
#include <csignal>
#include <iomanip>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <thread>

#include <sys/resource.h>
#include <unistd.h>

using namespace std::chrono_literals;

namespace vz {
namespace {

volatile std::sig_atomic_t interrupted = 0;
void signal_handler(int) { interrupted = 1; }

struct Options {
    PoolOptions pool;
    std::string wallet, worker;
    std::optional<std::string> hash_hex;
    std::optional<Kernel> kernel;
    Placement placement = Placement::spread;
    unsigned seconds = 20, threads = 0, api_port = 4048;
    bool benchmark = false, self_test = false, help = false, version = false;
    bool pin = true, thread_stats = false, api_explicit = false, time_limit = false;
};

unsigned number(std::string_view text, unsigned min, unsigned max) {
    unsigned value;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end || value < min || value > max)
        throw std::runtime_error("invalid numeric option: " + std::string(text));
    return value;
}

Options parse_options(int argc, char** argv) {
    Options options;
    options.pool.password = "x";
    for (int i = 1; i < argc; ++i) {
        const std::string_view key = argv[i];
        const auto value = [&]() -> std::string_view {
            if (++i == argc) throw std::runtime_error("missing value for " + std::string(key));
            return argv[i];
        };
        if (key == "--help" || key == "-h") options.help = true;
        else if (key == "--version") options.version = true;
        else if (key == "--self-test") options.self_test = true;
        else if (key == "--hash-hex") options.hash_hex = value();
        else if (key == "--benchmark") options.benchmark = true;
        else if (key == "--seconds") {
            options.seconds = number(value(), 1, 86400);
            options.time_limit = true;
        }
        else if (key == "--threads" || key == "-t") options.threads = number(value(), 1, 1024);
        else if (key == "--pool" || key == "-o") options.pool.endpoints.push_back(parse_endpoint(value()));
        else if (key == "--wallet" || key == "-u") options.wallet = value();
        else if (key == "--worker") options.worker = value();
        else if (key == "--password" || key == "-p") options.pool.password = value();
        else if (key == "--diff1-target") options.pool.diff1_target = parse_target(value());
        else if (key == "--debug") options.pool.debug = true;
        else if (key == "--thread-stats") options.thread_stats = true;
        else if (key == "--no-affinity") options.pin = false;
        else if (key == "--placement") {
            const auto value_name = value();
            if (value_name == "spread") options.placement = Placement::spread;
            else if (value_name == "compact") options.placement = Placement::compact;
            else throw std::runtime_error("expected --placement spread or compact");
        }
        else if (key == "--share-timeout") options.pool.share_timeout = std::chrono::seconds(number(value(), 1, 600));
        else if (key == "--job-timeout") options.pool.job_timeout = std::chrono::seconds(number(value(), 10, 3600));
        else if (key == "--api-port") {
            options.api_port = number(value(), 0, 65535);
            options.api_explicit = true;
        } else if (key == "--kernel") {
            const auto mode = value();
            if (mode == "auto") options.kernel.reset();
            else {
                const auto found = std::find_if(kernels.begin(), kernels.end(), [&](Kernel kernel) {
                    return kernel_name(kernel) == mode;
                });
                if (found == kernels.end()) throw std::runtime_error("unknown kernel: " + std::string(mode));
                options.kernel = *found;
            }
        } else throw std::runtime_error("unknown option: " + std::string(key));
    }
    if (options.benchmark && !options.api_explicit) options.api_port = 0;
    return options;
}

void usage() {
    std::cout << "VerusZen Miner " VERUSZEN_VERSION << R"( | VerusHash 2.3 | Linux x86-64
Usage:
  veruszen --pool stratum+tcp://host:port --wallet ADDRESS [options]
  veruszen --benchmark --threads 16 --seconds 20 [--kernel auto]
  veruszen --self-test
  veruszen --hash-hex HEX  Hash a serialized preimage with the reference kernel

  --pool, -o URL       Repeat to configure ordered failover
  --wallet, -u ID      Verus wallet address or identity
  --worker NAME        Defaults to the hostname
  --password, -p TEXT  Defaults to x
  --diff1-target HEX   Override the Equihash diff-1 target for set_difficulty
  --threads, -t N      Defaults to all CPUs in the current affinity mask
  --kernel MODE        auto, portable, aes, aes-avx, vaes256, vaes512, vaes512-avx,
                       journal, interleave2, vpcl256, vaes-vpcl256, vaes-vpcl512
  --no-affinity        Let the OS schedule workers inside the current mask
  --placement MODE    spread across L3 caches (default), or compact by CPU ID
  --seconds N         Offline benchmark duration or optional mining time limit
  --share-timeout N   Seconds before a submit is counted unconfirmed (30)
  --job-timeout N     Seconds without a usable job before failover (120)
  --api-port PORT     127.0.0.1 only, default 4048, 0 disables
  --thread-stats      Include per-thread counts in HTTP JSON
  --debug             Log job changes and share RPC IDs
  --version           Print version
)";
}

void set_username(Options& options) {
    if (options.wallet.empty() || options.wallet.find_first_of(" \t\r\n") != std::string::npos)
        throw std::runtime_error("mining requires --wallet ADDRESS");
    if (options.worker.empty()) {
        char hostname[256]{};
        options.worker = gethostname(hostname, sizeof(hostname) - 1) == 0 ? hostname : "veruszen";
    }
    for (auto& ch : options.worker) {
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '_' || ch == '-')) ch = '-';
    }
    if (options.worker.empty()) options.worker = "veruszen";
    options.pool.username = options.wallet + '.' + options.worker;
}

struct Sample {
    Clock::time_point at;
    uint64_t hashes;
    double work;
};

class History {
public:
    explicit History(Clock::time_point start) { samples_.push_back({start, 0, 0}); }
    void add(Sample sample) {
        while (samples_.size() > 1 && samples_[1].at < sample.at - 900s) samples_.pop_front();
        samples_.push_back(sample);
    }
    double hash_rate(std::chrono::seconds window) const {
        return rate(window, [](const Sample& s) { return static_cast<double>(s.hashes); });
    }
    double pool_rate(std::chrono::seconds window) const {
        return rate(window, [](const Sample& s) { return s.work; });
    }
private:
    template<class Getter>
    double rate(std::chrono::seconds window, Getter getter) const {
        const auto& end = samples_.back();
        const auto from = end.at - window;
        const auto next = std::lower_bound(samples_.begin(), samples_.end(), from,
                                           [](const Sample& s, auto time) { return s.at < time; });
        auto base = getter(*next);
        auto began = next->at;
        if (next != samples_.begin() && next->at > from) {
            const auto prev = std::prev(next);
            const double fraction = std::chrono::duration<double>(from - prev->at).count() /
                std::chrono::duration<double>(next->at - prev->at).count();
            base = getter(*prev) + fraction * (base - getter(*prev));
            began = from;
        }
        const auto elapsed = std::chrono::duration<double>(end.at - began).count();
        return elapsed > 0 ? (getter(end) - base) / elapsed : 0;
    }
    std::deque<Sample> samples_;
};

Json snapshot(const State& state, const Options& options, const History& history,
              const Json& machine, const Sample& sample) {
    const int index = state.pool_index;
    const auto job = state.job.load();
    const double seconds = std::chrono::duration<double>(sample.at - state.started).count();
    Json data = {{"version", VERUSZEN_VERSION}, {"algorithm", "VerusHash 2.3"}, {"cpu", machine},
        {"uptime_seconds", seconds}, {"threads", state.workers.size()}, {"affinity", options.pin},
        {"pool", index < 0 ? Json(nullptr) : Json(options.pool.endpoints[index].label())},
        {"worker", options.worker}, {"job", job ? Json(job->id) : Json(nullptr)},
        {"connections", state.connections.load()}, {"pool_rtt_ms", state.rtt_ms.load()},
        {"total_hashes", sample.hashes}, {"hashrate", {{"total_hs", seconds > 0 ? sample.hashes / seconds : 0.0},
            {"10s", history.hash_rate(10s)}, {"60s", history.hash_rate(60s)}, {"900s", history.hash_rate(900s)}}},
        {"pool_effective_hs", {{"60s", history.pool_rate(60s)}, {"900s", history.pool_rate(900s)}}},
        {"shares", {{"accepted", state.accepted.load()}, {"rejected", state.rejected.load()},
            {"stale", state.stale.load()}, {"duplicate", state.duplicate.load()},
            {"local_stale", state.stale_local.load()}, {"queue_dropped", state.queue_dropped.load()},
            {"unconfirmed", state.unconfirmed.load()}}}};
    if (options.thread_stats) {
        auto counts = Json::array();
        for (const auto& worker : state.workers) counts.push_back(worker.hashes.load(std::memory_order_relaxed));
        data["thread_hashes"] = std::move(counts);
    }
    return data;
}

int execute(Options options) {
    if (options.help) { usage(); return 0; }
    if (options.version) { std::cout << "VerusZen " VERUSZEN_VERSION " (VerusHash 2.3)\n"; return 0; }
    init_hash();
    if (options.hash_hex) {
        std::cout << hex(reference_hash(unhex(*options.hash_hex))) << '\n';
        return 0;
    }
    hash_self_test();
    if (options.self_test) {
        std::cout << "VerusHash 2.3 self-test passed for all supported kernels\n";
        return 0;
    }
    if (!options.benchmark) {
        if (options.pool.endpoints.empty()) throw std::runtime_error("mining requires at least one --pool");
        set_username(options);
    }
    const auto kernel = options.kernel.value_or(automatic_kernel());
    if (!supported(kernel)) throw std::runtime_error("requested kernel unavailable on this CPU/OS");
    const auto cpus = available_cpus(options.placement);
    if (options.threads == 0) options.threads = static_cast<unsigned>(cpus.size());
    if (options.threads == 0 || options.threads > cpus.size()) throw std::runtime_error("threads exceed available logical CPUs");

    const auto isa = cpu_features();
    const Json machine = {{"model", cpu_name()}, {"amd_family", isa.amd_family},
        {"kernel", kernel_name(kernel)}, {"features",
        {{"aes_pclmul", isa.aes}, {"avx2", isa.avx2}, {"vaes", isa.vaes},
         {"vpclmulqdq", isa.vpclmul}, {"avx512f", isa.avx512}}}};
    log("VerusZen " VERUSZEN_VERSION " | VerusHash 2.3 | " + cpu_name() + " | " + std::string(kernel_name(kernel)) +
        " | threads=" + std::to_string(options.threads));
    struct sigaction action{};
    action.sa_handler = signal_handler;
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, nullptr);
    sigaction(SIGTERM, &action, nullptr);

    State state(options.threads);
    if (options.benchmark) state.job.store(std::make_shared<Job>(benchmark_job()));
    History history(state.started);
    std::atomic<std::shared_ptr<const std::string>> status;
    std::atomic<bool> failed{false};
    const auto guarded = [&](auto function) {
        return [&, function = std::move(function)] {
            try { function(); }
            catch (const std::exception& failure) {
                log(failure.what());
                failed = true;
                state.stop = true;
            }
        };
    };
    std::vector<std::jthread> threads;
    // Stop all service threads before jthread destructors run if startup throws.
    struct Stop { State& state; ~Stop() { state.stop = true; } } stop{state};
    for (std::size_t i = 0; i < options.threads; ++i)
        threads.emplace_back(guarded([&, i] { mine(state, i, kernel, options.pin ? cpus[i] : -1, options.benchmark); }));
    if (!options.benchmark) threads.emplace_back(guarded([&] { run_pools(state, options.pool); }));
    if (options.api_port) threads.emplace_back(guarded([&] { run_api(state, options.api_port, status); }));

    const auto deadline = options.benchmark || options.time_limit
        ? state.started + std::chrono::seconds(options.seconds) : Clock::time_point::max();
    auto next_sample = state.started;
    auto next_log = state.started + 10s;
    while (!interrupted && !state.stop && Clock::now() < deadline) {
        const auto now = Clock::now();
        if (now >= next_sample) {
            const Sample sample{now, state.total_hashes(), state.accepted_work.load()};
            history.add(sample);
            status.store(std::make_shared<const std::string>(snapshot(state, options, history, machine, sample).dump()));
            next_sample = now + 1s;
        }
        if (!options.benchmark && now >= next_log) {
            log("Hashrate " + std::to_string(history.hash_rate(10s) / 1e6) + " MH/s | accepted=" +
                std::to_string(state.accepted.load()) + " rejected=" + std::to_string(state.rejected.load()));
            next_log = now + 10s;
        }
        std::this_thread::sleep_for(25ms);
    }
    state.stop = true;
    const auto finished = Clock::now();
    threads.clear();
    const Sample final{finished, state.total_hashes(), state.accepted_work.load()};
    history.add(final);
    auto report = snapshot(state, options, history, machine, final);
    rusage resources{};
    getrusage(RUSAGE_SELF, &resources);
    const auto cpu_seconds = [](const timeval& t) { return double(t.tv_sec) + double(t.tv_usec) / 1e6; };
    report["resources"] = {{"max_rss_kib", resources.ru_maxrss},
                           {"cpu_seconds", cpu_seconds(resources.ru_utime) + cpu_seconds(resources.ru_stime)}};
    report["mode"] = options.benchmark ? "benchmark" : "mining";
    std::cout << report.dump() << '\n';
    return failed ? 1 : 0;
}

} // namespace
} // namespace vz

int main(int argc, char** argv) {
    try {
        return vz::execute(vz::parse_options(argc, argv));
    } catch (const std::exception& error) {
        vz::log(error.what());
        return 1;
    }
}
