#pragma once
// C++17/C++23 RAII wrapper for c-ares 1.34.9, the asynchronous DNS client: a Channel with a thread of its
// own resolves names and queries records, and the answer goes to a callback or a std::future. parse() reads
// a raw DNS answer. Errors carry the library's ARES_* status as std::error_code (cares::errc).

#ifdef _WIN32
#if defined(_WINSOCKAPI_) && !defined(_WINSOCK2API_)
#error "Before cares.hpp, include <winsock2.h> ahead of <windows.h> or define WIN32_LEAN_AND_MEAN"
#endif
#ifndef NOMINMAX
#define NOMINMAX // ares.h includes <windows.h>, whose min and max macros break std::min and std::max
#endif
#endif
#include <ares.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace cares {

// Everything up to the end of shared is common to the C++17 and C++23 variants below: one category object,
// so error codes compare equal in a program that mixes both standards.

// The ARES_* status codes of ares.h, as std::error_code: e.code == cares::errc::not_found.
enum class errc {
    no_data = ARES_ENODATA, // the name exists, but has no record of the type asked for
    format_error = ARES_EFORMERR,
    server_failure = ARES_ESERVFAIL,
    not_found = ARES_ENOTFOUND, // the name does not exist (NXDOMAIN)
    not_implemented = ARES_ENOTIMP,
    refused = ARES_EREFUSED,
    bad_query = ARES_EBADQUERY,
    bad_name = ARES_EBADNAME,
    bad_family = ARES_EBADFAMILY,
    bad_response = ARES_EBADRESP,
    connection_refused = ARES_ECONNREFUSED,
    timeout = ARES_ETIMEOUT, // no server answered in time
    end_of_file = ARES_EOF,
    file_error = ARES_EFILE,
    no_memory = ARES_ENOMEM,
    destruction = ARES_EDESTRUCTION, // the Channel was destroyed or moved from
    bad_string = ARES_EBADSTR,
    bad_flags = ARES_EBADFLAGS,
    no_name = ARES_ENONAME,
    bad_hints = ARES_EBADHINTS,
    not_initialized = ARES_ENOTINITIALIZED,
    load_iphlpapi = ARES_ELOADIPHLPAPI,
    addr_get_network_params = ARES_EADDRGETNETWORKPARAMS,
    cancelled = ARES_ECANCELLED,
    bad_service = ARES_ESERVICE,
    no_server = ARES_ENOSERVER,
};

} // namespace cares

template <>
struct std::is_error_code_enum<cares::errc> : std::true_type {};

namespace cares {

// name() "c-ares"; message() is ares_strerror()'s text.
inline const std::error_category& category() noexcept
{
    struct Category : std::error_category {
        const char* name() const noexcept override { return "c-ares"; }
        std::string message(int c) const override { return ares_strerror(c); }
    };
    static const Category c;
    return c;
}

inline std::error_code make_error_code(errc e) noexcept { return {static_cast<int>(e), category()}; }

struct Error {
    std::error_code code; // compare: e.code == cares::errc::not_found
    std::string message;
};

enum class Family { any = AF_UNSPEC, ipv4 = AF_INET, ipv6 = AF_INET6 };

struct Address {
    std::string ip; // "192.0.2.1", "2001:db8::1"
    Family family;  // ipv4 or ipv6
    std::chrono::seconds ttl; // of the address or of a CNAME record that leads to it, whichever ends first
};

struct Host {
    std::string canonicalName; // from the last CNAME of the answer; without one, the name asked for
    std::vector<Address> addresses; // at least one; the best one to connect to comes first (RFC 6724)
};

// The record types that query() asks for and Record can hold.
enum class RecordType {
    A = ARES_REC_TYPE_A,
    AAAA = ARES_REC_TYPE_AAAA,
    CNAME = ARES_REC_TYPE_CNAME,
    MX = ARES_REC_TYPE_MX,
    TXT = ARES_REC_TYPE_TXT,
    NS = ARES_REC_TYPE_NS,
    PTR = ARES_REC_TYPE_PTR,
    SRV = ARES_REC_TYPE_SRV,
};

// Names are written as c-ares does: a byte that is not printable as \DDD, a special character after a \.
// Nothing else is checked: a server can send any name.
struct A {
    std::string ip;
};
struct AAAA {
    std::string ip;
};
struct CNAME {
    std::string name;
};
struct MX {
    std::uint16_t preference; // the lowest is tried first
    std::string exchange;
};
struct TXT {
    std::vector<std::string> strings; // raw bytes; SPF, DKIM and the like mean them joined together
};
struct NS {
    std::string name;
};
struct PTR {
    std::string name;
};
struct SRV {
    std::uint16_t priority, weight, port;
    std::string target;
};

struct Record {
    std::string name;
    std::chrono::seconds ttl;
    std::variant<A, AAAA, CNAME, MX, TXT, NS, PTR, SRV> data;
};

struct Options {
    // As c-ares reads them, separated by commas: "1.1.1.1,9.9.9.9:5353,[2606:4700:4700::1111]:53".
    // Empty: the servers of the system, also after they change.
    std::string servers;
    // How long to wait for the first answer of a server, at least 250 ms. Later c-ares goes by how fast the
    // server has been, and waits up to twice as long in each next round. 0: the system's setting, but at most
    // 5 s, else 2 s.
    std::chrono::milliseconds timeout{0};
    // How many times to ask each server. 0: the system's setting, else 3.
    int tries = 0;
};

namespace shared {

// ares_library_init counts its calls in a plain int, so it must not run in two threads at once. Never undone:
// ares_library_cleanup has nothing to free.
inline int initLibrary()
{
    static const int status = ares_library_init(ARES_LIB_INIT_ALL);
    return status;
}

// A request that C has not ended yet.
struct Pending {
    virtual ~Pending() = default;
    virtual void destroyed() noexcept = 0; // calls back with errc::destruction
};

// The C channel. Owned by the Channel, by every pending request and by every call into C on the stack.
struct State {
    State() = default;
    State(const State&) = delete;
    State& operator=(const State&) = delete;
    ~State()
    {
        ares_destroy(channel); // NULL does nothing
#ifdef _WIN32
        if (winsock)
            WSACleanup();
#endif
    }

    ares_channel_t* channel = nullptr;
    std::atomic<bool> closing{false}; // ~Channel has started: no new requests
    std::atomic<std::thread::id> callbackThread{std::thread::id()}; // C holds a lock: one callback at a time
    std::mutex mutex; // guards pending; never held during a callback
    std::set<Pending*> pending;
    std::atomic<std::thread::id> cancelThread{std::thread::id()}; // is in cancel(), so it owns the state
    bool orphaned = false; // a callback has destroyed the Channel; guarded by the lock of C, like callbacks
#ifdef _WIN32
    // c-ares leaves this to its user. Windows counts the calls, from any thread.
    WSADATA wsaData{};
    bool winsock = WSAStartup(MAKEWORD(2, 2), &wsaData) == 0;
#endif
};

inline std::string ipText(int family, const void* ip)
{
    char text[INET6_ADDRSTRLEN] = "";
    ares_inet_ntop(family, ip, text, sizeof(text));
    return text;
}

inline Host toHost(const ares_addrinfo& info)
{
    Host host;
    const char* name = info.name;
    int cnameTtl = INT_MAX;
    for (const ares_addrinfo_cname* c = info.cnames; c; c = c->next) { // also set by /etc/hosts and "192.0.2.1"
        name = c->name;
        cnameTtl = std::min<int>(cnameTtl, c->ttl);
    }
    if (name)
        host.canonicalName = name;
    for (const ares_addrinfo_node* n = info.nodes; n; n = n->ai_next) {
        const void* ip = &reinterpret_cast<const sockaddr_in*>(n->ai_addr)->sin_addr;
        if (n->ai_family == AF_INET6)
            ip = &reinterpret_cast<const sockaddr_in6*>(n->ai_addr)->sin6_addr;
        host.addresses.push_back({ipText(n->ai_family, ip), static_cast<Family>(n->ai_family),
                                  std::chrono::seconds(std::min<int>(n->ai_ttl, cnameTtl))});
    }
    return host;
}

// The answer section, without the types that Record cannot hold and classes other than IN.
inline std::vector<Record> toRecords(const ares_dns_record_t* dns)
{
    std::vector<Record> records;
    const std::size_t count = ares_dns_record_rr_cnt(dns, ARES_SECTION_ANSWER);
    for (std::size_t i = 0; i < count; ++i) {
        const ares_dns_rr_t* rr = ares_dns_record_rr_get_const(dns, ARES_SECTION_ANSWER, i);
        if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN)
            continue;
        const auto text = [rr](ares_dns_rr_key_t key) -> std::string {
            const char* s = ares_dns_rr_get_str(rr, key);
            return s ? s : "";
        };
        const auto number = [rr](ares_dns_rr_key_t key) { return ares_dns_rr_get_u16(rr, key); };
        Record r{ares_dns_rr_get_name(rr), std::chrono::seconds(ares_dns_rr_get_ttl(rr)), {}};
        switch (ares_dns_rr_get_type(rr)) {
        case ARES_REC_TYPE_A: r.data = A{ipText(AF_INET, ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR))}; break;
        case ARES_REC_TYPE_AAAA:
            r.data = AAAA{ipText(AF_INET6, ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR))};
            break;
        case ARES_REC_TYPE_CNAME: r.data = CNAME{text(ARES_RR_CNAME_CNAME)}; break;
        case ARES_REC_TYPE_MX: r.data = MX{number(ARES_RR_MX_PREFERENCE), text(ARES_RR_MX_EXCHANGE)}; break;
        case ARES_REC_TYPE_TXT: {
            TXT txt;
            for (std::size_t k = 0; k < ares_dns_rr_get_abin_cnt(rr, ARES_RR_TXT_DATA); ++k) {
                std::size_t size = 0;
                const unsigned char* s = ares_dns_rr_get_abin(rr, ARES_RR_TXT_DATA, k, &size);
                txt.strings.emplace_back(reinterpret_cast<const char*>(s), size);
            }
            r.data = std::move(txt);
            break;
        }
        case ARES_REC_TYPE_NS: r.data = NS{text(ARES_RR_NS_NSDNAME)}; break;
        case ARES_REC_TYPE_PTR: r.data = PTR{text(ARES_RR_PTR_DNAME)}; break;
        case ARES_REC_TYPE_SRV:
            r.data = SRV{number(ARES_RR_SRV_PRIORITY), number(ARES_RR_SRV_WEIGHT), number(ARES_RR_SRV_PORT),
                         text(ARES_RR_SRV_TARGET)};
            break;
        default: continue;
        }
        records.push_back(std::move(r));
    }
    return records;
}

} // namespace shared
} // namespace cares

// C++23: std::expected and std::span. Older: the header-only tl::expected and span-lite (which
// itself uses std::span in C++20), fetched by CMake and installed next to this header.
// Each variant opens its own inline namespace, so a program mixing C++17 and C++23 targets gets
// distinct symbols instead of one inline function name with two different return types.
#if __has_include(<version>)
#include <version>
#endif
#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
#include <expected>
#include <span>
namespace cares { inline namespace cxx23 {
using std::expected;
using std::span;
using std::unexpected;
#else
#include <nonstd/span.hpp>
#include <tl/expected.hpp>
namespace cares { inline namespace cxx17 {
using nonstd::span;
using tl::expected;
using tl::unexpected;
#endif

template <class T>
using Result = expected<T, Error>;

// The exception API for every function: throws std::system_error(code, message).
template <class T>
T orThrow(Result<T> r)
{
    if (!r) {
        const Error& e = r.error();
        if (e.message == e.code.message())
            throw std::system_error(e.code); // what() would repeat the same text twice
        throw std::system_error(e.code, e.message);
    }
    if constexpr (!std::is_void_v<T>)
        return std::move(*r);
}

// Must be copyable. Empty: nobody wants the answer.
template <class T>
using Callback = std::function<void(Result<T>)>;

namespace detail {

inline unexpected<Error> fail(int status)
{
    const std::error_code code(status, category());
    return unexpected<Error>(Error{code, code.message()});
}

inline Result<std::vector<Record>> toResult(int status, const ares_dns_record_t* dns)
{
    if (status != ARES_SUCCESS)
        return fail(status);
    std::vector<Record> records = shared::toRecords(dns);
    if (records.empty())
        return fail(ARES_ENODATA);
    return records;
}

// noexcept: there is nobody to catch an exception of a callback, so it ends the program, as in std::thread.
template <class T>
void call(Callback<T> callback, Result<T> result) noexcept
{
    if (callback)
        callback(std::move(result));
}

template <class T, class Make>
Result<T> orNoMemory(Make make) noexcept
{
    try {
        return make();
    } catch (const std::bad_alloc&) {
        return fail(ARES_ENOMEM);
    }
}

template <class T>
struct Request final : shared::Pending {
    Request(std::shared_ptr<shared::State> s, Callback<T> c) : state(std::move(s)), callback(std::move(c)) {}
    void tell(Result<T> result) noexcept
    {
        call(std::move(callback), std::move(result));
        callback = nullptr; // a moved-from std::function may still hold a copy (libc++), and that the Channel
    }
    void destroyed() noexcept override
    {
        tell(orNoMemory<T>([]() -> Result<T> { return fail(ARES_EDESTRUCTION); }));
    }

    std::shared_ptr<shared::State> state;
    Callback<T> callback;
};

// The end of a request, called by C. convert() makes the Result; C's data dies after this call.
template <class T, class Convert>
void finish(void* arg, int status, Convert convert) noexcept
{
    std::unique_ptr<Request<T>> request(static_cast<Request<T>*>(arg));
    const std::shared_ptr<shared::State>& state = request->state;
    {
        const std::lock_guard<std::mutex> lock(state->mutex);
        state->pending.erase(request.get());
    }
    Result<T> result = orNoMemory<T>([&] { return convert(status); });

    const std::thread::id outer = state->callbackThread.exchange(std::this_thread::get_id());
    request->tell(std::move(result)); // destroys the callback too: it may own the Channel
    state->callbackThread = outer;
    // The last request destroys the state. ares_destroy waits for the threads of c-ares, and this can be one,
    // unless it is in cancel().
    if (state->orphaned && outer == std::thread::id() && state->cancelThread != std::this_thread::get_id()) {
        Request<T>* const r = request.release();
        try {
            std::thread([r] { delete r; }).detach();
        } catch (...) { // no new thread to be had: the idle channel leaks, as destroying it here could hang
        }
    }
}

inline void onHost(void* arg, int status, int /*timeouts*/, ares_addrinfo* info)
{
    struct Free {
        void operator()(ares_addrinfo* i) const noexcept { ares_freeaddrinfo(i); }
    };
    const std::unique_ptr<ares_addrinfo, Free> owner(info);
    finish<Host>(arg, status, [&](int s) -> Result<Host> {
        if (s != ARES_SUCCESS)
            return fail(s);
        return shared::toHost(*info);
    });
}

inline void onRecords(void* arg, ares_status_t status, std::size_t /*timeouts*/, const ares_dns_record_t* dns)
{
    finish<std::vector<Record>>(arg, status, [&](int s) { return toResult(s, dns); });
}

template <class T, class Start>
std::future<Result<T>> toFuture(Start start)
{
    const auto promise = std::make_shared<std::promise<Result<T>>>(); // shared: std::function must be copyable
    std::future<Result<T>> future = promise->get_future();
    start([promise](Result<T> r) { promise->set_value(std::move(r)); });
    return future;
}

} // namespace detail

// Sends DNS queries and waits for the answers on a thread of its own. Owns an ares_channel_t; move-only.
//
// Every request calls its callback exactly once, whatever happens: with the answer, with an error (also a
// name that C rejects), on cancel() and in ~Channel. Callbacks of one Channel run one at a time, on the
// thread of the Channel, or inside resolve(), query(), cancel() and ~Channel on the thread that called them.
//  - Meanwhile other threads wait in every method, so keep a callback short, never wait in it for a future
//    of the same Channel, and call no method while holding a lock that a callback takes.
//  - It may start new requests, call cancel(), and destroy the Channel. Do not repeat a request at once
//    after any error: some (bad_name, destruction) come before the method returns, so it would never end.
//  - In ~Channel it can still use the Channel, but not through the std::unique_ptr or std::optional that is
//    being reset: that is already empty.
//  - An exception that leaves it calls std::terminate, as in std::thread.
//
// Safe to use from many threads, except to move or destroy it. While requests are pending, move it only if
// no callback uses it.
class Channel {
public:
    // Errors: bad_string (servers), not_implemented (c-ares was built without threads), no_memory,
    // server_failure (no thread or no event system), not_initialized (no Winsock).
    static Result<Channel> create(const Options& options = {})
    {
        if (!ares_threadsafety())
            return unexpected<Error>(Error{errc::not_implemented, "c-ares was built without CARES_THREADS"});
        if (options.servers.find('\0') != std::string::npos)
            return detail::fail(ARES_EBADSTR);
        Channel c;
        if (const int status = shared::initLibrary(); status != ARES_SUCCESS)
            return detail::fail(status);
#ifdef _WIN32
        if (!c.state_->winsock)
            return detail::fail(ARES_ENOTINITIALIZED);
#endif
        ares_options o{};
        const auto ms = options.timeout.count();
        o.timeout = ms > INT_MAX ? INT_MAX : ms < 0 ? 0 : static_cast<int>(ms); // C takes 0 as not set
        o.tries = options.tries;
        o.maxtimeout = o.timeout > 5000 ? INT_MAX : 0; // C cuts timeouts to 5 s (MAX_TIMEOUT_MS) if this is not set
        int status = ares_init_options(&c.state_->channel, &o,
                                       ARES_OPT_EVENT_THREAD | ARES_OPT_TIMEOUTMS | ARES_OPT_MAXTIMEOUTMS |
                                           ARES_OPT_TRIES);
        if (status == ARES_SUCCESS && !options.servers.empty())
            status = ares_set_servers_csv(c.state_->channel, options.servers.c_str());
        if (status != ARES_SUCCESS)
            return detail::fail(status);
        return c;
    }

    Channel(Channel&&) noexcept = default;
    Channel& operator=(Channel&& other) noexcept
    {
        Channel taken(std::move(other)); // takes our old channel below and closes it
        std::swap(state_, taken.state_);
        return *this;
    }

    // Ends all pending requests with errc::destruction; their callbacks run before it returns. Waits for a
    // callback running on another thread. Called in a callback, it leaves the end of the thread of the Channel
    // to a new thread, as a thread cannot wait for itself.
    ~Channel()
    {
        if (!state_)
            return;
        state_->closing = true;
        if (state_->callbackThread == std::this_thread::get_id()) {
            state_->orphaned = true; // C is on the stack: the last owner of the state destroys it later
            endPending(); // not left to ares_cancel: it misses what C is just sending or cancelling
            ares_cancel(state_->channel);
        } else {
            ares_destroy(state_->channel); // state_ must stay: a callback on another thread may be reading it
            state_->channel = nullptr;
        }
    }

    // The addresses of a name (ares_getaddrinfo): from the hosts file, else from DNS, also with the search
    // domains of the system. An address as text gives itself.
    // Errors: not_found, no_data, timeout, connection_refused, server_failure, refused, bad_name, ...
    void resolve(std::string_view name, Family family, Callback<Host> callback)
    {
        start(name, std::move(callback), [family](ares_channel_t* c, const char* n, void* arg) {
            ares_addrinfo_hints hints{};
            hints.ai_flags = ARES_AI_CANONNAME;
            hints.ai_family = static_cast<int>(family);
            ares_getaddrinfo(c, n, nullptr, &hints, detail::onHost, arg);
        });
    }

    std::future<Result<Host>> resolve(std::string_view name, Family family = Family::any)
    {
        return detail::toFuture<Host>([&](Callback<Host> done) { resolve(name, family, std::move(done)); });
    }

    // The records of exactly this name (ares_query_dnsrec), at least one. The answer can also hold the CNAME
    // records that lead to the one asked for; types that Record cannot hold are left out.
    // Errors: as resolve().
    void query(std::string_view name, RecordType type, Callback<std::vector<Record>> callback)
    {
        start(name, std::move(callback), [type](ares_channel_t* c, const char* n, void* arg) {
            ares_query_dnsrec(c, n, ARES_CLASS_IN, static_cast<ares_dns_rec_type_t>(type), detail::onRecords, arg,
                              nullptr);
        });
    }

    std::future<Result<std::vector<Record>>> query(std::string_view name, RecordType type)
    {
        return detail::toFuture<std::vector<Record>>(
            [&](Callback<std::vector<Record>> done) { query(name, type, std::move(done)); });
    }

    // Ends all pending requests with errc::cancelled; their callbacks run before it returns. As in C, a call in
    // a callback can miss a request that C is just sending; that one goes on.
    void cancel()
    {
        const std::shared_ptr<shared::State> state = state_; // a callback may destroy this object
        if (state && !state->closing) {
            state->cancelThread = std::this_thread::get_id();
            ares_cancel(state->channel);
            state->cancelThread = std::thread::id();
        }
    }

private:
    Channel() : state_(std::make_shared<shared::State>()) {}

    template <class T, class Start>
    void start(std::string_view name, Callback<T> callback, Start startC)
    {
        const std::shared_ptr<shared::State> state = state_; // a callback may destroy this object
        if (!state || state->closing) // C would not call back a request made from inside such a refusal
            return detail::call<T>(std::move(callback), detail::fail(ARES_EDESTRUCTION));
        // C would ask for the part before a NUL. It refuses "a..b", and calls back under its lock as always.
        const std::string n(name.find('\0') == std::string_view::npos ? name : "a..b");
        auto request = std::make_unique<detail::Request<T>>(state, std::move(callback));
        {
            const std::lock_guard<std::mutex> lock(state->mutex);
            state->pending.insert(request.get());
        }
        startC(state->channel, n.c_str(), request.release());
    }

    // Only in a callback: the lock of C, held by this thread, keeps the requests alive.
    void endPending() noexcept
    {
        for (;;) {
            shared::Pending* request = nullptr;
            {
                const std::lock_guard<std::mutex> lock(state_->mutex);
                if (state_->pending.empty())
                    return;
                request = state_->pending.extract(state_->pending.begin()).value();
            }
            request->destroyed();
        }
    }

    std::shared_ptr<shared::State> state_;
};

// The records of a raw DNS answer, for example from DNS over HTTPS (ares_dns_parse). The result is the one
// that Channel::query gives for the same answer, also not_found and the other errors that a server reports.
// Errors in the packet itself: bad_response, bad_name, format_error (empty, or over 65535 bytes). An answer that
// the server has cut to fit into UDP (TC flag) is bad_response too; query() then asks again over TCP by itself,
// and takes such an answer only if it came over TCP.
inline Result<std::vector<Record>> parse(span<const std::uint8_t> packet)
{
    struct Free {
        void operator()(ares_dns_record_t* d) const noexcept { ares_dns_record_destroy(d); }
    };
    ares_dns_record_t* dns = nullptr;
    int status = ares_dns_parse(packet.data(), packet.size(), 0, &dns);
    const std::unique_ptr<ares_dns_record_t, Free> owner(dns);
    if (status == ARES_SUCCESS) {
        if (ares_dns_record_get_flags(dns) & ARES_FLAG_TC)
            return unexpected<Error>(Error{errc::bad_response, "The answer is cut short (TC flag), ask over TCP"});
        switch (ares_dns_record_get_rcode(dns)) { // as ares_dns_query_reply_tostatus, which is not public
        case ARES_RCODE_FORMERR: status = ARES_EFORMERR; break;
        case ARES_RCODE_SERVFAIL: status = ARES_ESERVFAIL; break;
        case ARES_RCODE_NXDOMAIN: status = ARES_ENOTFOUND; break;
        case ARES_RCODE_NOTIMP: status = ARES_ENOTIMP; break;
        case ARES_RCODE_REFUSED: status = ARES_EREFUSED; break;
        default: break;
        }
    }
    return detail::toResult(status, dns);
}

}} // namespace cares::cxx23 or cares::cxx17
