#pragma once

#include "work.hpp"

namespace vz {

struct Endpoint {
    std::string host, port;
    std::string label() const;
};

struct PoolOptions {
    std::vector<Endpoint> endpoints;
    std::string username, password;
    Digest diff1_target = parse_target("0007ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    std::chrono::seconds share_timeout{30}, job_timeout{120};
    bool debug = false;
};

Endpoint parse_endpoint(std::string_view url);
void run_pools(State& state, const PoolOptions& options);
void run_api(State& state, unsigned port, const std::atomic<std::shared_ptr<const std::string>>& status);
void log(std::string_view message);

} // namespace vz
