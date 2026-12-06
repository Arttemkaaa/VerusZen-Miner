#include "net.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cctype>
#include <cstring>
#include <iostream>
#include <map>
#include <optional>
#include <stdexcept>
#include <syncstream>
#include <thread>
#include <utility>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace std::chrono_literals;

namespace vz {
namespace {

constexpr std::size_t max_line = 64 * 1024;
constexpr std::size_t max_pending = 64;
constexpr std::size_t max_jobs = 32;

class Socket {
public:
    explicit Socket(int fd = -1) : fd_(fd) {}
    ~Socket() { if (fd_ >= 0) close(fd_); }
    Socket(Socket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Socket(const Socket&) = delete;
    int fd() const { return fd_; }
    bool valid() const { return fd_ >= 0; }
private:
    int fd_;
};

short ready(const Socket& socket, short events, int timeout_ms) {
    pollfd item{socket.fd(), events, 0};
    const int result = poll(&item, 1, timeout_ms);
    if (result < 0 && errno != EINTR) throw std::runtime_error("poll failed");
    return result > 0 ? item.revents : 0;
}

Socket connect_to(const Endpoint& endpoint, const State& state) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* addresses = nullptr;
    const int result = getaddrinfo(endpoint.host.c_str(), endpoint.port.c_str(), &hints, &addresses);
    if (result != 0) throw std::runtime_error(gai_strerror(result));
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> guard(addresses, freeaddrinfo);
    const auto deadline = Clock::now() + 8s;
    for (auto* addr = addresses; addr && !state.stop; addr = addr->ai_next) {
        Socket socket(::socket(addr->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        if (!socket.valid()) continue;
        int connected = ::connect(socket.fd(), addr->ai_addr, addr->ai_addrlen);
        if (connected != 0 && errno == EINPROGRESS) {
            while (!state.stop && Clock::now() < deadline) {
                if (!ready(socket, POLLOUT, 100)) continue;
                int error = 0;
                socklen_t size = sizeof(error);
                if (getsockopt(socket.fd(), SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0)
                    connected = 0;
                break;
            }
        }
        if (connected == 0) {
            const int one = 1;
            setsockopt(socket.fd(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            return socket;
        }
    }
    throw std::runtime_error("TCP connection failed");
}

void send_line(const Socket& socket, std::string_view line, const State& state,
               std::chrono::milliseconds timeout = 3000ms) {
    const auto deadline = Clock::now() + timeout;
    while (!line.empty() && !state.stop) {
        const auto written = send(socket.fd(), line.data(), line.size(), MSG_NOSIGNAL);
        if (written > 0) {
            line.remove_prefix(static_cast<std::size_t>(written));
        } else if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (Clock::now() >= deadline) throw std::runtime_error("TCP send timed out");
            if (ready(socket, POLLOUT, 20) & (POLLHUP | POLLERR)) throw std::runtime_error("TCP send failed");
        } else {
            throw std::runtime_error("TCP send failed");
        }
    }
}

struct ConnectionLost : std::runtime_error { using std::runtime_error::runtime_error; };
struct Pending {
    Clock::time_point sent;
    double work;
    std::string job_id;
};

class Session {
public:
    Session(State& state, const PoolOptions& options, const Endpoint& endpoint, uint64_t epoch)
        : state_(state), options_(options), socket_(connect_to(endpoint, state)), nonce_epoch_(epoch << 32) {}

    ~Session() {
        state_.unconfirmed.fetch_add(pending_.size(), std::memory_order_relaxed);
        state_.job.store(nullptr, std::memory_order_release);
        state_.drop_queued();
        state_.pool_index = -1;
    }

    void run(int pool_index) {
        state_.pool_index = pool_index;
        ++state_.connections;
        request(1, "mining.subscribe", Json::array({"VerusZen/" VERUSZEN_VERSION}));
        while (!state_.stop) {
            const short events = ready(socket_, POLLIN, 20);
            if (events & POLLIN) read_messages();
            if (events & (POLLHUP | POLLERR | POLLNVAL)) throw ConnectionLost("pool closed TCP connection");

            const auto now = Clock::now();
            if (!authorized_ && now - connected_ > 15s) throw ConnectionLost("Stratum handshake timed out");
            if (authorized_ && now - last_job_ > options_.job_timeout)
                throw ConnectionLost("no usable VerusHash 2.3 job before timeout");
            expire_pending(now);
            if (authorized_) submit_queued();
        }
    }

private:
    void request(uint64_t id, std::string_view method, const Json& params) {
        const auto line = Json{{"id", id}, {"method", method}, {"params", params}}.dump() + '\n';
        try { send_line(socket_, line, state_); }
        catch (const std::runtime_error& error) { throw ConnectionLost(error.what()); }
    }

    void read_messages() {
        char buffer[8192];
        const auto bytes = recv(socket_.fd(), buffer, sizeof(buffer), 0);
        if (bytes == 0) throw ConnectionLost("pool closed TCP connection");
        if (bytes < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
            throw ConnectionLost("TCP receive failed");
        }
        incoming_.append(buffer, static_cast<std::size_t>(bytes));
        std::size_t start = 0;
        while (true) {
            const auto end = incoming_.find('\n', start);
            if (end == std::string::npos) break;
            if (end - start > max_line) throw ConnectionLost("Stratum line exceeds limit");
            const auto message = Json::parse(incoming_.begin() + start, incoming_.begin() + end, nullptr, false);
            try {
                if (!message.is_object()) throw std::runtime_error("invalid JSON-RPC message");
                if (message.contains("method")) notification(message);
                else response(message);
            } catch (const ConnectionLost&) {
                throw;
            } catch (const std::exception& error) {
                log(std::string("Stratum message ignored: ") + error.what());
            }
            start = end + 1;
        }
        incoming_.erase(0, start);
        if (incoming_.size() > max_line) throw ConnectionLost("Stratum line exceeds limit");
    }

    static uint64_t parse_id(const Json& id) {
        if (id.is_number_unsigned()) return id.get<uint64_t>();
        if (id.is_string()) {
            const auto& text = id.get_ref<const std::string&>();
            uint64_t number;
            const auto end = text.data() + text.size();
            const auto parsed = std::from_chars(text.data(), end, number);
            if (parsed.ec == std::errc{} && parsed.ptr == end) return number;
        }
        return 0;
    }

    void extranonce(const Json& prefix, const Json& length) {
        const auto& encoded = prefix.get_ref<const std::string&>();
        if (encoded.size() > 64) throw std::runtime_error("oversized extranonce1");
        auto bytes = unhex(encoded);
        if (!length.is_null() && (!length.is_number_integer() || length.get<int64_t>() != 32 - int64_t(bytes.size())))
            throw std::runtime_error("invalid extranonce2 length");
        if (subscribed_ && bytes != extranonce1_) {
            clear_jobs();
            deferred_job_.reset();
            ++nonce_epoch_;
        }
        extranonce1_ = std::move(bytes);
    }

    void response(const Json& message) {
        if (!message.contains("id")) return;
        const auto id = parse_id(message["id"]);
        const Json nil;
        const auto& error = message.contains("error") ? message["error"] : nil;
        const auto& result = message.contains("result") ? message["result"] : nil;
        if (id == 1 && !subscribed_) {
            if (!error.is_null() || !result.is_array() || result.size() < 2)
                throw ConnectionLost("subscription rejected: " + error.dump());
            extranonce(result[1], result.size() > 2 ? result[2] : nil);
            subscribed_ = true;
            request(2, "mining.authorize", Json::array({options_.username, options_.password}));
        } else if (id == 2 && subscribed_ && !authorized_) {
            if (!error.is_null() || result != true) throw ConnectionLost("authorization rejected: " + error.dump());
            authorized_ = true;
            if (deferred_job_ && target_) install_job(std::exchange(deferred_job_, std::nullopt).value());
        } else if (const auto it = pending_.find(id); it != pending_.end()) {
            const auto pending = it->second;
            pending_.erase(it);
            const double elapsed = std::chrono::duration<double, std::milli>(Clock::now() - pending.sent).count();
            const double previous = state_.rtt_ms.load(std::memory_order_relaxed);
            state_.rtt_ms.store(previous ? 0.8 * previous + 0.2 * elapsed : elapsed, std::memory_order_relaxed);
            if (result == true && error.is_null()) {
                ++state_.accepted;
                state_.accepted_work.fetch_add(pending.work, std::memory_order_relaxed);
                log("Share accepted id=" + std::to_string(id) + " job=" + pending.job_id +
                    " rtt_ms=" + std::to_string(static_cast<unsigned>(elapsed)));
            } else {
                ++state_.rejected;
                const auto code = error.is_array() && !error.empty() ? error[0] :
                    error.is_object() ? error.value("code", Json()) : Json();
                auto detail = error.dump();
                std::transform(detail.begin(), detail.end(), detail.begin(),
                               [](unsigned char ch) { return std::tolower(ch); });
                if (code == 22 || detail.find("duplicate") != std::string::npos) ++state_.duplicate;
                else if (code == 21 || detail.find("stale") != std::string::npos ||
                         detail.find("job not found") != std::string::npos) ++state_.stale;
                log("Share rejected id=" + std::to_string(id) + " error=" + error.dump());
            }
        } else if (id > 2 && options_.debug) {
            log("Late or unknown Stratum response id=" + std::to_string(id));
        }
    }

    void notification(const Json& message) {
        const auto method = message.at("method").get<std::string>();
        const auto& params = message.at("params");
        if (method == "mining.set_target") {
            target_ = parse_target(params.at(0).get_ref<const std::string&>());
        } else if (method == "mining.set_difficulty") {
            target_ = difficulty_target(params.at(0).get<double>(), options_.diff1_target);
        } else if (method == "mining.set_extranonce") {
            const Json nil;
            extranonce(params.at(0), params.size() > 1 ? params.at(1) : nil);
        } else if (method == "mining.notify") {
            if (authorized_ && target_) install_job(params);
            else deferred_job_ = params;
        } else if (method == "client.reconnect") {
            // Reconnect using the explicitly configured endpoints.
            throw ConnectionLost("pool requested reconnect");
        } else if (options_.debug) {
            log("Stratum notification " + method);
        }
        if (authorized_ && target_ && deferred_job_)
            install_job(std::exchange(deferred_job_, std::nullopt).value());
    }

    void install_job(const Json& params) {
        std::shared_ptr<const Job> job;
        try {
            job = std::make_shared<Job>(parse_job(params, extranonce1_, *target_, nonce_epoch_));
        } catch (...) {
            clear_jobs();
            throw;
        }
        last_job_ = Clock::now();
        const auto previous = state_.job.load(std::memory_order_acquire);
        const bool block_changed = previous &&
            !std::equal(job->wire.begin() + 4, job->wire.begin() + 36, previous->wire.begin() + 4);
        if (params.at(7).get<bool>() || block_changed) jobs_.clear();

        if (previous && previous->epoch == job->epoch && previous->id == job->id &&
            previous->wire == job->wire && previous->target == job->target) {
            if (jobs_.empty()) jobs_.push_back(previous);
            return;
        }
        std::erase_if(jobs_, [&](const auto& old) { return old->id == job->id; });
        jobs_.push_back(job);
        if (jobs_.size() > max_jobs) jobs_.pop_front();
        state_.job.store(job, std::memory_order_release);
        if (options_.debug) log("Job " + job->id + " target=" + params_target(job->target) +
                                " clean=" + std::to_string(params.at(7).get<bool>() || block_changed));
    }

    static std::string params_target(Digest target) {
        std::reverse(target.begin(), target.end());
        return hex(target);
    }

    void clear_jobs() {
        jobs_.clear();
        state_.job.store(nullptr, std::memory_order_release);
        state_.drop_queued();
    }

    void expire_pending(Clock::time_point now) {
        while (!pending_.empty() && now - pending_.begin()->second.sent > options_.share_timeout) {
            log("Share response timed out id=" + std::to_string(pending_.begin()->first));
            ++state_.unconfirmed;
            pending_.erase(pending_.begin());
        }
    }

    void submit_queued() {
        for (auto& share : state_.take_shares()) {
            const auto it = std::find_if(jobs_.begin(), jobs_.end(), [&](const auto& current) {
                return current->epoch == share.job->epoch && current->id == share.job->id &&
                       current->wire == share.job->wire;
            });
            if (it == jobs_.end() || !meets_target(share.hash, (*it)->target)) {
                ++state_.stale_local;
                continue;
            }
            if (pending_.size() >= max_pending) {
                ++state_.queue_dropped;
                continue;
            }
            const auto id = next_id_++;
            pending_.emplace(id, Pending{Clock::now(), expected_hashes((*it)->target), share.job->id});
            request(id, "mining.submit", submission(share, options_.username));
            if (options_.debug) log("Share submitted id=" + std::to_string(id) + " job=" + share.job->id);
        }
    }

    State& state_;
    const PoolOptions& options_;
    Socket socket_;
    uint64_t nonce_epoch_;
    uint64_t next_id_ = 3;
    bool subscribed_ = false, authorized_ = false;
    std::vector<uint8_t> extranonce1_;
    std::optional<Digest> target_;
    std::optional<Json> deferred_job_;
    std::deque<std::shared_ptr<const Job>> jobs_;
    std::map<uint64_t, Pending> pending_;
    std::string incoming_;
    const Clock::time_point connected_ = Clock::now();
    Clock::time_point last_job_ = connected_;
};

} // namespace

void log(std::string_view message) { std::osyncstream(std::cerr) << message << '\n'; }

std::string Endpoint::label() const { return host + ':' + port; }

Endpoint parse_endpoint(std::string_view url) {
    constexpr std::string_view scheme = "stratum+tcp://";
    if (url.starts_with(scheme)) url.remove_prefix(scheme.size());
    const auto colon = url.rfind(':');
    if (colon == std::string_view::npos || colon == 0) throw std::runtime_error("expected stratum+tcp://host:port");
    auto host = url.substr(0, colon);
    const auto port = url.substr(colon + 1);
    unsigned number;
    const auto end = port.data() + port.size();
    const auto parsed = std::from_chars(port.data(), end, number);
    if (parsed.ec != std::errc{} || parsed.ptr != end || number == 0 || number > 65535 ||
        host.find_first_of("/ \t\r\n@") != std::string_view::npos)
        throw std::runtime_error("invalid Stratum endpoint");
    if (host.starts_with('[') && host.ends_with(']')) host = host.substr(1, host.size() - 2);
    if (host.empty()) throw std::runtime_error("empty Stratum host");
    return {std::string(host), std::string(port)};
}

void run_pools(State& state, const PoolOptions& options) {
    unsigned failures = 0;
    uint64_t epoch = 0;
    for (std::size_t index = 0; !state.stop; index = (index + 1) % options.endpoints.size()) {
        const auto& pool = options.endpoints[index];
        const auto start = Clock::now();
        try {
            log("Connecting to " + pool.label());
            Session session(state, options, pool, ++epoch);
            state.rtt_ms = 0;
            session.run(static_cast<int>(index));
        } catch (const std::exception& error) {
            if (!state.stop) log(pool.label() + " disconnected: " + error.what());
        }
        if (Clock::now() - start > 30s) failures = 0;
        const auto delay = std::chrono::seconds(1u << std::min<unsigned>(4, failures / options.endpoints.size()));
        ++failures;
        const auto until = Clock::now() + delay;
        while (!state.stop && Clock::now() < until) std::this_thread::sleep_for(50ms);
    }
}

void run_api(State& state, unsigned port, const std::atomic<std::shared_ptr<const std::string>>& status) {
    Socket listener(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!listener.valid()) throw std::runtime_error("HTTP socket failed");
    const int one = 1;
    setsockopt(listener.fd(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        listen(listener.fd(), 16) != 0) throw std::runtime_error("HTTP bind/listen failed on 127.0.0.1:" + std::to_string(port));
    while (!state.stop) {
        if (!(ready(listener, POLLIN, 100) & POLLIN)) continue;
        Socket client(accept4(listener.fd(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
        if (!client.valid()) continue;
        const auto deadline = Clock::now() + 500ms;
        std::string request;
        while (!state.stop && request.find('\n') == std::string::npos && request.size() < 4096 && Clock::now() < deadline) {
            if (!(ready(client, POLLIN, 20) & POLLIN)) continue;
            char buffer[1024];
            const auto size = recv(client.fd(), buffer, sizeof(buffer), 0);
            if (size <= 0) break;
            request.append(buffer, static_cast<std::size_t>(size));
        }
        const auto snapshot = status.load();
        const bool found = request.starts_with("GET /status HTTP/") || request.starts_with("GET / HTTP/");
        const std::string body = found && snapshot ? *snapshot : "{}";
        const std::string reply = std::string("HTTP/1.1 ") + (found ? "200 OK" : "404 Not Found") +
            "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        try { send_line(client, reply, state, 500ms); } catch (const std::runtime_error&) {}
    }
}

} // namespace vz
