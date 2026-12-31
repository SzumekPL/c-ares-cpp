#undef NDEBUG // keep asserts in Release builds
#include <cares.hpp>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
#ifndef _WIN32
#include <arpa/inet.h>
#include <unistd.h>
#endif

// The wrapper must give exactly what the C API gives, above all on bad input. Every question goes through a
// raw ares_channel_t and through cares::Channel, to the same DNS server in this program (127.0.0.1, a port
// from the system); every packet goes through ares_dns_parse and cares::parse.
// Deliberate differences (fixes):
//  1. A name or a server list with a NUL inside is an error; C uses the part before it.
//  2. An answer without a single record that Record can hold is errc::no_data; C reports success.
//  3. A timeout above 5 s is used as given; C cuts it to 5 s without a word.
//  4. A callback may destroy its Channel; in C ares_destroy then waits for its own thread for ever.
//  5. Every request gets its callback; C leaves out one made inside a refusal while the channel is destroyed.
//  6. The TTL of an address is cut to that of the CNAME records before it, which Host does not have.
//  7. parse() reports an answer with the TC flag (cut short) as an error; C leaves it to the caller to look.

// The function behind the status of ares_query_dnsrec; not in the public headers.
extern "C" ares_status_t ares_dns_query_reply_tostatus(ares_dns_rcode_t rcode, size_t ancount);

#if defined(__GNUC__) && !defined(__clang__) // GCC inlines only one of the pair and takes free() for a mismatch
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif
// Fails the n-th operator new of this thread (0: the next one) with std::bad_alloc.
thread_local int failNew = -1;
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
constexpr bool canFailNew = false; // MSVC's debug containers allocate in noexcept constructors: std::terminate
#else
constexpr bool canFailNew = true;
#endif

void* operator new(std::size_t size)
{
    if (failNew >= 0 && failNew-- == 0)
        throw std::bad_alloc();
    if (void* p = std::malloc(size ? size : 1))
        return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

namespace {

using namespace std::chrono_literals;
using cares::Channel;
using cares::errc;
using cares::Family;
using cares::RecordType;
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;
using Records = std::vector<cares::Record>;

int compared = 0, errors = 0;

// c-ares allocates through these, so a channel that is never destroyed shows up in `live`.
std::atomic<int> live{0};
thread_local int failMalloc = -1;

void* countedMalloc(std::size_t n)
{
    if (failMalloc >= 0 && failMalloc-- == 0)
        return nullptr;
    void* p = std::malloc(n ? n : 1);
    live += p != nullptr;
    return p;
}
void countedFree(void* p)
{
    live -= p != nullptr;
    std::free(p);
}
void* countedRealloc(void* p, std::size_t n)
{
    if (!p)
        return countedMalloc(n);
    if (failMalloc >= 0 && failMalloc-- == 0)
        return nullptr;
    return std::realloc(p, n ? n : 1);
}

// ---- DNS packets

struct Rr {
    std::string name;
    int type;
    std::uint32_t ttl;
    Bytes data;
    int rrClass = 1;
};

void put16(Bytes& b, unsigned v)
{
    b.push_back(static_cast<std::uint8_t>(v >> 8));
    b.push_back(static_cast<std::uint8_t>(v));
}
void put(Bytes& b, const Bytes& more) { b.insert(b.end(), more.begin(), more.end()); }

Bytes wireName(const std::string& name)
{
    Bytes b;
    for (std::size_t at = 0; at < name.size();) {
        const std::size_t end = std::min<std::size_t>(name.find('.', at), name.size());
        b.push_back(static_cast<std::uint8_t>(end - at));
        b.insert(b.end(), name.begin() + static_cast<std::ptrdiff_t>(at), name.begin() + static_cast<std::ptrdiff_t>(end));
        at = end + 1;
    }
    b.push_back(0);
    return b;
}

Bytes numbersAndName(std::initializer_list<unsigned> numbers, const std::string& name)
{
    Bytes b;
    for (const unsigned n : numbers)
        put16(b, n);
    put(b, wireName(name));
    return b;
}

Bytes strings(const std::vector<std::string>& list)
{
    Bytes b;
    for (const std::string& s : list) {
        b.push_back(static_cast<std::uint8_t>(s.size()));
        b.insert(b.end(), s.begin(), s.end());
    }
    return b;
}

Bytes packet(unsigned id, const Bytes& question, int rcode, const std::vector<Rr>& answers)
{
    Bytes b;
    put16(b, id);
    put16(b, 0x8180u | static_cast<unsigned>(rcode)); // answer, recursion desired and available
    put16(b, 1);
    put16(b, static_cast<unsigned>(answers.size()));
    put16(b, 0);
    put16(b, 0);
    put(b, question);
    for (const Rr& rr : answers) {
        put(b, wireName(rr.name));
        put16(b, static_cast<unsigned>(rr.type));
        put16(b, static_cast<unsigned>(rr.rrClass));
        put16(b, rr.ttl >> 16);
        put16(b, rr.ttl & 0xFFFF);
        put16(b, static_cast<unsigned>(rr.data.size()));
        put(b, rr.data);
    }
    return b;
}

Bytes question(const std::string& name, int type)
{
    Bytes b = wireName(name);
    put16(b, static_cast<unsigned>(type));
    put16(b, 1);
    return b;
}

// ---- What the server knows. Any other name: NXDOMAIN.

struct Entry {
    enum Mode { normal, silent, wrongId, wrongQuestion, cut, junk, zeroBytes, wrongIdFirst } mode = normal;
    int rcode = 0;
    std::size_t cutTo = 0;
    std::vector<Rr> answers{}; // given for the type asked for, with all CNAME and `always` records
    bool always = false;       // give all of them, whatever type was asked for
};

const std::string chain = "alias.test";

const std::map<std::string, Entry>& zone()
{
    static const std::map<std::string, Entry> z = [] {
        const Bytes v4{192, 0, 2, 1}, v4b{255, 255, 255, 255}, zero(4, 0);
        const Bytes v6{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        const Rr a{"a.test", 1, 300, v4};
        std::map<std::string, Entry> m;
        m["a.test"] = {Entry::normal, 0, 0, {a, {"a.test", 1, 0, v4b}, {"a.test", 1, 0x7FFFFFFF, zero}}};
        m["ttl.test"] = {Entry::normal, 0, 0, {{"ttl.test", 1, 0x80000000u, v4}, {"ttl.test", 1, 0xFFFFFFFFu, v4}}};
        m["aaaa.test"] = {Entry::normal, 0, 0, {{"aaaa.test", 28, 60, v6}, {"aaaa.test", 28, 61, Bytes(16, 0)}}};
        m["both.test"] = {Entry::normal, 0, 0, {{"both.test", 1, 60, v4}, {"both.test", 28, 61, v6}}};
        m[chain] = {Entry::normal, 0, 0,
                    {{chain, 5, 10, wireName("middle.test")},
                     {"middle.test", 5, 20, wireName("end.test")},
                     {"end.test", 1, 30, v4},
                     {"end.test", 28, 31, v6}}};
        m["mx.test"] = {Entry::normal, 0, 0,
                        {{"mx.test", 15, 5, numbersAndName({10}, "mail.test")},
                         {"mx.test", 15, 5, numbersAndName({0}, "")},
                         {"mx.test", 15, 5, numbersAndName({65535}, "b.mail.test")}}};
        m["txt.test"] = {Entry::normal, 0, 0,
                         {{"txt.test", 16, 3600, strings({"v=spf1 ", "-all"})},
                          {"txt.test", 16, 3600, strings({""})},
                          {"txt.test", 16, 3600, strings({std::string("\0\xFF\n\"\\", 5), "", std::string(255, 'x')})}}};
        m["ns.test"] = {Entry::normal, 0, 0, {{"ns.test", 2, 5, wireName("ns1.test")}}};
        m["1.2.0.192.in-addr.arpa"] = {Entry::normal, 0, 0, {{"1.2.0.192.in-addr.arpa", 12, 5, wireName("host.test")}}};
        m["_sip._tcp.test"] = {Entry::normal, 0, 0,
                               {{"_sip._tcp.test", 33, 5, numbersAndName({1, 2, 5060}, "sip.test")},
                                {"_sip._tcp.test", 33, 5, numbersAndName({65535, 65535, 65535}, "")}}};
        // Names with bytes that need escaping in text.
        m["odd.test"] = {Entry::normal, 0, 0,
                         {{"odd.test", 5, 5, Bytes{4, 'a', '.', '\\', 0, 3, 0xFF, ' ', '"', 0}}}};
        // A chain out of order.
        m["unordered.test"] = {Entry::normal, 0, 0,
                               {{"middle.test", 5, 20, wireName("end.test")},
                                {"unordered.test", 5, 10, wireName("middle.test")},
                                {"end.test", 1, 30, v4}}};
        // Types and classes that Record cannot hold, around one that it can.
        const Rr soa{"x.test", 6, 5, [] {
                         Bytes b = wireName("ns.test");
                         put(b, wireName("root.test"));
                         put(b, Bytes(20, 1));
                         return b;
                     }()};
        const Rr unknown{"x.test", 65280, 5, {1, 2, 3}}, chaos{"x.test", 1, 5, v4, 3};
        m["mixed.test"] = {Entry::normal, 0, 0, {soa, unknown, chaos, a, soa}, true};
        m["foreign.test"] = {Entry::normal, 0, 0, {soa, unknown, chaos}, true}; // difference 2
        m["cnameonly.test"] = {Entry::normal, 0, 0, {{"cnameonly.test", 5, 5, wireName("end.test")}}};
        m["nodata.test"] = {};
        for (int rcode = 1; rcode < 16; ++rcode) {
            m["rcode" + std::to_string(rcode) + ".test"] = {Entry::normal, rcode, 0, {}};
            m["rcode" + std::to_string(rcode) + "a.test"] = {Entry::normal, rcode, 0, {a}, true};
        }
        m["silent.test"] = {Entry::silent};
        m["counted.test"] = {Entry::silent}; // only where the questions are counted
        m["wrongid.test"] = {Entry::wrongId, 0, 0, {a}, true};
        m["wrongquestion.test"] = {Entry::wrongQuestion, 0, 0, {a}, true};
        m["wrongidfirst.test"] = {Entry::wrongIdFirst, 0, 0, {a}, true};
        m["zerobytes.test"] = {Entry::zeroBytes};
        m["junk.test"] = {Entry::junk};
        for (const std::size_t to : {1u, 2u, 11u, 12u, 20u, 40u})
            m["cut" + std::to_string(to) + ".test"] = {Entry::cut, 0, to, {a, a}, true};
        // The IPv4 half answers, the IPv6 half does not, and the other way round.
        m["only4.test"] = {Entry::normal, 0, 0, {{"only4.test", 1, 60, v4}}};
        m["only6.test"] = {Entry::normal, 0, 0, {{"only6.test", 28, 60, v6}}};
        return m;
    }();
    return z;
}

#ifdef _WIN32
using Socket = SOCKET;
void closeSocket(Socket s) { closesocket(s); }
#else
using Socket = int;
void closeSocket(Socket s) { close(s); }
#endif

Socket udpSocket(sockaddr_in& address)
{
    const Socket s = socket(AF_INET, SOCK_DGRAM, 0);
    address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    [[maybe_unused]] int r = bind(s, reinterpret_cast<const sockaddr*>(&address), sizeof(address)); // port 0: any
    assert(r == 0);
    socklen_t size = sizeof(address);
    r = getsockname(s, reinterpret_cast<sockaddr*>(&address), &size);
    assert(r == 0);
    return s;
}

class Server {
public:
    Server() : socket_(udpSocket(address_)), thread_([this] { run(); }) {}
    ~Server()
    {
        stop_ = true;
        sendto(socket_, "x", 1, 0, reinterpret_cast<const sockaddr*>(&address_), sizeof(address_)); // wakes run()
        thread_.join();
        closeSocket(socket_);
    }
    std::string address() const { return "127.0.0.1:" + std::to_string(ntohs(address_.sin_port)); }
    Bytes lastReply()
    {
        const std::lock_guard lock(mutex_);
        return last_;
    }
    int questions(const std::string& name) // how often it was asked for this name
    {
        const std::lock_guard lock(mutex_);
        return questions_[name];
    }

private:
    void run()
    {
        std::mt19937 random(1);
        char buffer[2048];
        while (!stop_) {
            sockaddr_in from{};
            socklen_t size = sizeof(from);
            const auto n = recvfrom(socket_, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&from), &size);
            if (n < 17) // also errors: Windows reports here that an earlier reply found nobody
                continue;
            const Bytes query(buffer, buffer + n);
            std::string name;
            std::size_t at = 12;
            for (; query[at]; at += query[at] + 1u)
                name += (name.empty() ? "" : ".") + std::string(buffer + at + 1, query[at]);
            const int type = query[at + 1] * 256 + query[at + 2];
            const Bytes asked(query.begin() + 12, query.begin() + static_cast<std::ptrdiff_t>(at) + 5);
            const unsigned id = query[0] * 256u + query[1];

            const auto found = zone().find(name);
            const Entry e = found == zone().end() ? Entry{Entry::normal, 3} : found->second;
            std::vector<Rr> answers;
            for (const Rr& rr : e.answers)
                if (e.always || rr.type == type || rr.type == 5)
                    answers.push_back(rr);
            Bytes reply = packet(id, asked, e.rcode, answers);
            switch (e.mode) {
            case Entry::normal: break;
            case Entry::silent: reply.clear(); break;
            case Entry::wrongId: reply[1] ^= 1; break;
            case Entry::wrongQuestion: reply = packet(id, question("other.test", type), 0, answers); break;
            case Entry::cut: reply.resize(e.cutTo); break;
            case Entry::junk:
                for (std::size_t i = 2; i < reply.size(); ++i)
                    reply[i] = static_cast<std::uint8_t>(random());
                reply[5] = 2; // two questions: never a valid packet
                break;
            case Entry::zeroBytes: send({}, from); reply.clear(); break;
            case Entry::wrongIdFirst: {
                Bytes other = reply;
                other[0] ^= 0x80;
                send(other, from);
                break;
            }
            }
            {
                const std::lock_guard lock(mutex_);
                last_ = reply;
                ++questions_[name];
            }
            if (!reply.empty())
                send(reply, from);
        }
    }
    void send(const Bytes& b, const sockaddr_in& to)
    {
        sendto(socket_, reinterpret_cast<const char*>(b.data()), static_cast<int>(b.size()), 0,
               reinterpret_cast<const sockaddr*>(&to), sizeof(to));
    }

    sockaddr_in address_{};
    Socket socket_;
    std::atomic<bool> stop_{false};
    std::mutex mutex_;
    Bytes last_;
    std::map<std::string, int> questions_;
    std::thread thread_; // last: starts when the rest is ready
};

// ---- Both sides as text

std::string errorText(int status) { return "error " + std::to_string(status) + " " + ares_strerror(status); }

std::string hex(const void* data, std::size_t size)
{
    std::string s;
    for (std::size_t i = 0; i < size; ++i) {
        char two[3];
        std::snprintf(two, sizeof(two), "%02x", static_cast<const unsigned char*>(data)[i]);
        s += two;
    }
    return s;
}

// The C side: addresses as bytes, to check the text of the wrapper with inet_pton.
std::string recordsText(int status, const ares_dns_record_t* dns)
{
    if (status != ARES_SUCCESS)
        return errorText(status);
    std::string s;
    for (std::size_t i = 0; i < ares_dns_record_rr_cnt(dns, ARES_SECTION_ANSWER); ++i) {
        const ares_dns_rr_t* rr = ares_dns_record_rr_get_const(dns, ARES_SECTION_ANSWER, i);
        std::string data;
        std::size_t size = 0;
        switch (ares_dns_rr_get_type(rr)) {
        case ARES_REC_TYPE_A: data = "A " + hex(ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR), 4); break;
        case ARES_REC_TYPE_AAAA: data = "AAAA " + hex(ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR), 16); break;
        case ARES_REC_TYPE_CNAME: data = std::string("CNAME ") + ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME); break;
        case ARES_REC_TYPE_NS: data = std::string("NS ") + ares_dns_rr_get_str(rr, ARES_RR_NS_NSDNAME); break;
        case ARES_REC_TYPE_PTR: data = std::string("PTR ") + ares_dns_rr_get_str(rr, ARES_RR_PTR_DNAME); break;
        case ARES_REC_TYPE_MX:
            data = "MX " + std::to_string(ares_dns_rr_get_u16(rr, ARES_RR_MX_PREFERENCE)) + " " +
                   ares_dns_rr_get_str(rr, ARES_RR_MX_EXCHANGE);
            break;
        case ARES_REC_TYPE_SRV:
            data = "SRV " + std::to_string(ares_dns_rr_get_u16(rr, ARES_RR_SRV_PRIORITY)) + " " +
                   std::to_string(ares_dns_rr_get_u16(rr, ARES_RR_SRV_WEIGHT)) + " " +
                   std::to_string(ares_dns_rr_get_u16(rr, ARES_RR_SRV_PORT)) + " " +
                   ares_dns_rr_get_str(rr, ARES_RR_SRV_TARGET);
            break;
        case ARES_REC_TYPE_TXT:
            data = "TXT";
            for (std::size_t k = 0; k < ares_dns_rr_get_abin_cnt(rr, ARES_RR_TXT_DATA); ++k) {
                const unsigned char* t = ares_dns_rr_get_abin(rr, ARES_RR_TXT_DATA, k, &size);
                data += " [" + hex(t, size) + "]";
            }
            break;
        default: continue;
        }
        if (ares_dns_rr_get_class(rr) == ARES_CLASS_IN)
            s += std::string(ares_dns_rr_get_name(rr)) + " " + std::to_string(ares_dns_rr_get_ttl(rr)) + " " + data + "\n";
    }
    return s.empty() ? errorText(ARES_ENODATA) : s; // difference 2
}

std::string ipHex(const std::string& ip, int family)
{
    unsigned char bytes[16];
    assert(ares_inet_pton(family, ip.c_str(), bytes) == 1);
    return hex(bytes, family == AF_INET ? 4 : 16);
}

template <class T>
std::string failure(const cares::Result<T>& r)
{
    assert(!r && r.error().code.category() == cares::category());
    const bool own = r.error().message != r.error().code.message();
    return errorText(r.error().code.value()) + (own ? ": " + r.error().message : "");
}

std::string text(const cares::Result<Records>& r)
{
    if (!r)
        return failure(r);
    assert(!r->empty());
    std::string s;
    for (const cares::Record& record : *r) {
        s += record.name + " " + std::to_string(record.ttl.count()) + " ";
        struct Visitor {
            std::string operator()(const cares::A& v) const { return "A " + ipHex(v.ip, AF_INET); }
            std::string operator()(const cares::AAAA& v) const { return "AAAA " + ipHex(v.ip, AF_INET6); }
            std::string operator()(const cares::CNAME& v) const { return "CNAME " + v.name; }
            std::string operator()(const cares::NS& v) const { return "NS " + v.name; }
            std::string operator()(const cares::PTR& v) const { return "PTR " + v.name; }
            std::string operator()(const cares::MX& v) const
            {
                return "MX " + std::to_string(v.preference) + " " + v.exchange;
            }
            std::string operator()(const cares::SRV& v) const
            {
                return "SRV " + std::to_string(v.priority) + " " + std::to_string(v.weight) + " " +
                       std::to_string(v.port) + " " + v.target;
            }
            std::string operator()(const cares::TXT& v) const
            {
                std::string t = "TXT";
                for (const std::string& one : v.strings)
                    t += " [" + hex(one.data(), one.size()) + "]";
                return t;
            }
        };
        s += std::visit(Visitor{}, record.data) + "\n";
    }
    return s;
}

std::string hostText(int status, const ares_addrinfo* info)
{
    if (status != ARES_SUCCESS)
        return errorText(status);
    const char* name = info->name ? info->name : "";
    int ttl = INT_MAX;
    for (const ares_addrinfo_cname* c = info->cnames; c; c = c->next) {
        ttl = std::min<int>(ttl, c->ttl); // difference 6
        if (!c->next)
            name = c->name;
    }
    std::string s = std::string(name) + "\n";
    for (const ares_addrinfo_node* n = info->nodes; n; n = n->ai_next) {
        s += std::to_string(std::min<int>(ttl, n->ai_ttl)) + " ";
        if (n->ai_family == AF_INET) {
            sockaddr_in a;
            std::memcpy(&a, n->ai_addr, sizeof(a));
            s += hex(&a.sin_addr, 4) + "\n";
        } else {
            sockaddr_in6 a;
            std::memcpy(&a, n->ai_addr, sizeof(a));
            s += hex(&a.sin6_addr, 16) + "\n";
        }
    }
    return s;
}

std::string text(const cares::Result<cares::Host>& r)
{
    if (!r)
        return failure(r);
    std::string s = r->canonicalName + "\n";
    for (const cares::Address& a : r->addresses) {
        assert(a.family == Family::ipv4 || a.family == Family::ipv6);
        s += std::to_string(a.ttl.count()) + " " + ipHex(a.ip, static_cast<int>(a.family)) + "\n";
    }
    return s;
}

// After three answers c-ares waits only 250 ms for the next one, whatever the options say. So as many tries as
// a slow machine may need; a single one where the server is known to be silent.
constexpr int enoughTries = 4;

// The C API with the options that Channel::create sets.
class Raw {
public:
    explicit Raw(const std::string& servers, int timeout = 250, int tries = enoughTries)
    {
        ares_options o{};
        o.timeout = timeout;
        o.tries = tries;
        int status = ares_init_options(&channel_, &o, ARES_OPT_EVENT_THREAD | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES);
        assert(status == ARES_SUCCESS);
        status = ares_set_servers_csv(channel_, servers.c_str());
        assert(status == ARES_SUCCESS);
    }
    Raw(const Raw&) = delete;
    Raw& operator=(const Raw&) = delete;
    ~Raw() { ares_destroy(channel_); }

    std::future<std::string> query(const std::string& name, int type)
    {
        auto* p = new std::promise<std::string>;
        auto f = p->get_future();
        ares_query_dnsrec(
            channel_, name.c_str(), ARES_CLASS_IN, static_cast<ares_dns_rec_type_t>(type),
            [](void* arg, ares_status_t status, size_t, const ares_dns_record_t* dns) {
                const std::unique_ptr<std::promise<std::string>> done(static_cast<std::promise<std::string>*>(arg));
                done->set_value(recordsText(status, dns));
            },
            p, nullptr);
        return f;
    }
    std::future<std::string> resolve(const std::string& name, int family)
    {
        auto* p = new std::promise<std::string>;
        auto f = p->get_future();
        ares_addrinfo_hints hints{};
        hints.ai_flags = ARES_AI_CANONNAME;
        hints.ai_family = family;
        ares_getaddrinfo(
            channel_, name.c_str(), nullptr, &hints,
            [](void* arg, int status, int, ares_addrinfo* info) {
                const std::unique_ptr<std::promise<std::string>> done(static_cast<std::promise<std::string>*>(arg));
                done->set_value(hostText(status, info));
                ares_freeaddrinfo(info);
            },
            p);
        return f;
    }
    void cancel() { ares_cancel(channel_); }

private:
    ares_channel_t* channel_ = nullptr;
};

cares::Options options(const std::string& servers, std::chrono::milliseconds timeout = 250ms, int tries = enoughTries)
{
    cares::Options o;
    o.servers = servers;
    o.timeout = timeout;
    o.tries = tries;
    return o;
}

Channel open(const std::string& servers, std::chrono::milliseconds timeout = 250ms, int tries = enoughTries)
{
    return cares::orThrow(Channel::create(options(servers, timeout, tries)));
}

void same(const std::string& c, const std::string& cpp, const std::string& what)
{
    ++compared;
    errors += c.rfind("error", 0) == 0;
    if (c != cpp) {
        std::fprintf(stderr, "%s\nC:\n%s\nC++:\n%s\n", what.c_str(), c.c_str(), cpp.c_str());
        std::fflush(stderr);
    }
    assert(c == cpp);
}

bool isError(const std::string& s, int status) { return s == errorText(status); }

// ---- parse

std::string rawParse(const std::uint8_t* data, std::size_t size)
{
    ares_dns_record_t* dns = nullptr;
    ares_status_t status = ares_dns_parse(data, size, 0, &dns);
    if (status == ARES_SUCCESS)
        status = ares_dns_query_reply_tostatus(ares_dns_record_get_rcode(dns),
                                               ares_dns_record_rr_cnt(dns, ARES_SECTION_ANSWER));
    std::string s = recordsText(status, dns);
    if (dns && ares_dns_record_get_flags(dns) & ARES_FLAG_TC)
        s = errorText(ARES_EBADRESP) + ": The answer is cut short (TC flag), ask over TCP"; // difference 7
    ares_dns_record_destroy(dns);
    return s;
}

std::string compareParse(const Bytes& b, const std::string& what)
{
    const Bytes exact(b); // its own block, so that ASan sees a read past the end
    std::string c = rawParse(exact.data(), exact.size());
    same(c, text(cares::parse(exact)), "parse " + what + ": " + hex(b.data(), std::min<std::size_t>(b.size(), 200)));
    return c;
}

void testParse()
{
    assert(isError(compareParse({}, "empty"), ARES_EFORMERR));
    std::vector<Bytes> packets;
    for (const auto& [name, entry] : zone())
        packets.push_back(packet(0x1234, question(name, 1), entry.rcode, entry.answers));

    std::mt19937 random(7);
    for (const Bytes& p : packets) {
        compareParse(p, "whole");
        for (std::size_t n = 0; n < p.size(); ++n) // cut at every byte
            compareParse(Bytes(p.begin(), p.begin() + static_cast<std::ptrdiff_t>(n)), "cut");
        for (std::size_t i = 0; i < p.size(); ++i) // every byte broken, in four ways
            for (const int v : {0x00, 0xFF, 0xC0, static_cast<int>(random() & 0xFF)}) {
                Bytes q = p;
                q[i] = static_cast<std::uint8_t>(v);
                compareParse(q, "broken byte");
            }
        Bytes longer = p;
        put(longer, {1, 2, 3});
        compareParse(longer, "bytes after the end");
    }
    for (int i = 0; i < 3000; ++i) { // several broken bytes at once; random bytes behind a good header
        Bytes q = packets[random() % packets.size()];
        for (unsigned k = 1 + random() % 8; k; --k)
            q[random() % q.size()] = static_cast<std::uint8_t>(random());
        compareParse(q, "broken bytes");
        Bytes r = packet(1, question("a.test", 1), 0, {});
        r[7] = static_cast<std::uint8_t>(1 + random() % 3);
        for (unsigned k = random() % 80; k; --k)
            r.push_back(static_cast<std::uint8_t>(random() % 3 ? random() % 32 : random()));
        compareParse(r, "random");
    }

    // Difference 7, also when the part that is there looks like "no data" or "no such name".
    for (const Bytes& p : {packets[0], packet(1, question("a.test", 1), 0, {}), packet(1, question("a.test", 1), 3, {})}) {
        Bytes cut = p;
        cut[2] |= 2;
        compareParse(cut, "TC flag");
        assert(cares::parse(cut).error().code == errc::bad_response);
    }

    // Compression: a pointer back is fine; to itself, forward, or in a loop is not.
    const auto compressed = [](std::uint8_t hi, std::uint8_t lo) {
        Bytes b = packet(1, question("a.test", 1), 0, {});
        b[7] = 1;
        put(b, {hi, lo, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 192, 0, 2, 1});
        return b;
    };
    assert(compareParse(compressed(0xC0, 12), "pointer") == "a.test 5 A c0000201\n");
    assert(isError(compareParse(compressed(0xC0, 24), "pointer to itself"), ARES_EBADNAME));
    assert(isError(compareParse(compressed(0xC0, 26), "pointer forward"), ARES_EBADNAME));
    assert(isError(compareParse(compressed(0xFF, 0xFF), "pointer out of the packet"), ARES_EBADNAME));

    // The largest packet, and one byte more.
    std::vector<Rr> many;
    for (int i = 0; i < 250; ++i)
        many.push_back({"t", 16, 5, strings({std::string(240, 'x')})});
    Bytes big = packet(1, question("t", 16), 0, many);
    assert(big.size() < 65535);
    big.resize(65535);
    assert(!isError(compareParse(big, "65535 bytes"), ARES_EFORMERR));
    big.resize(65536);
    assert(isError(compareParse(big, "65536 bytes"), ARES_EFORMERR));

    // C runs out of memory at every point in turn, then C++ does.
    const Bytes full = packet(1, question("m", 1), 0, zone().at("mx.test").answers);
    int refused = 0;
    for (int n = 0;; ++n) {
        failMalloc = n;
        const std::string c = rawParse(full.data(), full.size());
        const bool failed = failMalloc < 0;
        failMalloc = n;
        const auto r = cares::parse(full);
        failMalloc = -1;
        same(c, text(r), "malloc fails");
        if (!failed)
            break;
        refused += !r && r.error().code == errc::no_memory;
    }
    assert(refused > 10);
    for (int n = 0; canFailNew; ++n) {
        failNew = n;
        try {
            const auto r = cares::parse(full);
            const bool failed = failNew < 0;
            failNew = -1;
            assert(r);
            if (!failed)
                break;
        } catch (const std::bad_alloc&) { // nothing may leak: checked at the end of main
            failNew = -1;
        }
    }
}

// ---- Questions to the server

void testQueries(Server& server)
{
    Raw raw(server.address()), rawOnce(server.address(), 250, 1);
    Channel channel = open(server.address()), once = open(server.address(), 250ms, 1);
    const auto compare = [&](const std::string& name, RecordType type, int expected) {
        const bool silent = expected == ARES_ETIMEOUT;
        const std::string c = (silent ? rawOnce : raw).query(name, static_cast<int>(type)).get();
        const auto r = (silent ? once : channel).query(name, type).get();
        same(c, text(r), "query " + name);
        assert(expected == ARES_SUCCESS ? c.rfind("error", 0) != 0 : isError(c, expected));
        return r;
    };

    // Good answers. parse() must make the same of the packet as query(). Each question once per channel: the
    // second answer would come from the cache, with a TTL that depends on the clock.
    const std::pair<const char*, RecordType> good[] = {
        {"a.test", RecordType::A},         {"ttl.test", RecordType::A},
        {"aaaa.test", RecordType::AAAA},   {"alias.test", RecordType::A},
        {"alias.test", RecordType::CNAME}, {"mx.test", RecordType::MX},
        {"txt.test", RecordType::TXT},     {"ns.test", RecordType::NS},
        {"1.2.0.192.in-addr.arpa", RecordType::PTR}, {"_sip._tcp.test", RecordType::SRV},
        {"odd.test", RecordType::CNAME},   {"mixed.test", RecordType::A},
        {"cnameonly.test", RecordType::MX}, {"wrongidfirst.test", RecordType::A},
        {"both.test.", RecordType::A}};
    for (const auto& [name, type] : good) {
        const auto r = compare(name, type, ARES_SUCCESS);
        same(text(r), text(cares::parse(server.lastReply())), std::string("parse of the answer for ") + name);
    }

    // Once by hand: the typed values, not only "the same as C".
    Records r = cares::orThrow(channel.query("alias.test", RecordType::AAAA).get());
    assert(r.size() == 3 && r[0].name == "alias.test" && r[0].ttl == 10s);
    assert(std::get<cares::CNAME>(r[1].data).name == "end.test");
    assert(std::get<cares::AAAA>(r[2].data).ip == "2001:db8::1");
    r = cares::orThrow(channel.query("ttl.test", RecordType::A).get());
    assert(std::get<cares::A>(r[0].data).ip == "192.0.2.1");
    r = cares::orThrow(channel.query("mx.test", RecordType::MX).get());
    assert(std::get<cares::MX>(r[0].data).preference == 10 && std::get<cares::MX>(r[0].data).exchange == "mail.test");
    r = cares::orThrow(channel.query("txt.test", RecordType::TXT).get());
    assert(std::get<cares::TXT>(r[0].data).strings == (std::vector<std::string>{"v=spf1 ", "-all"}));
    assert(std::get<cares::TXT>(r[2].data).strings[0] == std::string("\0\xFF\n\"\\", 5));
    r = cares::orThrow(channel.query("_sip._tcp.test", RecordType::SRV).get());
    const auto& srv = std::get<cares::SRV>(r[0].data);
    assert(srv.priority == 1 && srv.weight == 2 && srv.port == 5060 && srv.target == "sip.test");
    r = cares::orThrow(channel.query("odd.test", RecordType::CNAME).get());
    assert(std::get<cares::CNAME>(r[0].data).name == "a\\.\\\\\\000.\\255 \\\"");

    // The errors that a server reports; "no such name" and "no answer in time" are different codes.
    const auto fails = [&](const std::string& name, errc code) {
        const auto answer = compare(name, RecordType::A, static_cast<int>(code));
        assert(answer.error().code == code);
    };
    fails("nowhere.test", errc::not_found);
    fails("silent.test", errc::timeout);
    fails("nodata.test", errc::no_data);
    fails("foreign.test", errc::no_data); // difference 2
    for (int rcode = 1; rcode < 16; ++rcode)
        for (const char* suffix : {".test", "a.test"}) {
            const std::string name = "rcode" + std::to_string(rcode) + suffix;
            const std::string c = raw.query(name, 1).get();
            same(c, text(channel.query(name, RecordType::A).get()), name);
            same(c, text(cares::parse(server.lastReply())), "parse of the answer for " + name);
        }

    // Answers that are not answers.
    fails("wrongid.test", errc::timeout);
    fails("wrongquestion.test", errc::timeout);
    fails("zerobytes.test", errc::timeout);
    fails("junk.test", errc::bad_response);
    for (const auto& [name, entry] : zone())
        if (entry.mode == Entry::cut)
            fails(name, errc::bad_response);

    // Names, good and bad. Many never leave the program. (a.test has a TTL of 0, so it is never cached.)
    const std::string l63(63, 'l'), l64(64, 'l'), l61(61, 'l');
    const std::string n253 = l63 + "." + l63 + "." + l63 + "." + l61; // 253 characters
    const std::string names[] = {"", ".", "..", "a..b", ".a", "a.", l63, l64, n253, n253 + "l", n253 + ".", n253 + ".l",
                                 std::string(5000, 'n'), "sp ace.test", "tab\t.test", "\xC5\xBC.test", "\xFF", "a\\.b.test",
                                 "a\\", "a\\046b", "a\\999b", "a\\0", "x.onion", "onion", "x.ONION.", "*.test", "192.0.2.1",
                                 "::1", "%s%n", "A.TEST", "a.test."};
    for (const std::string& name : names) {
        same(raw.query(name, 1).get(), text(channel.query(name, RecordType::A).get()), "query " + name);
        for (const Family f : {Family::any, Family::ipv4, Family::ipv6})
            same(raw.resolve(name, static_cast<int>(f)).get(), text(channel.resolve(name, f).get()), "resolve " + name);
    }
    for (const int type : {0, 41, 255, 99999, -1}) // not record types, or not ones to ask for
        same(raw.query("a.test", type).get(), text(channel.query("a.test", static_cast<RecordType>(type)).get()), "type");
    for (const int family : {-1, 1, 12345})
        same(raw.resolve("a.test", family).get(), text(channel.resolve("a.test", static_cast<Family>(family)).get()),
             "family");

    // Difference 1.
    using namespace std::string_view_literals;
    assert(channel.query("a.test\0.evil"sv, RecordType::A).get().error().code == errc::bad_name);
    assert(channel.resolve("192.0.2.1\0"sv).get().error().code == errc::bad_name);
}

void testResolve(Server& server)
{
    for (const Family f : {Family::any, Family::ipv4, Family::ipv6}) {
        Raw raw(server.address()); // new ones for each family: nothing comes from the cache
        Channel channel = open(server.address());
        for (const char* name :
             {"both.test", "alias.test", "unordered.test", "only4.test", "only6.test", "a.test", "aaaa.test", "nodata.test",
                             "cnameonly.test", "nowhere.test", "junk.test", "rcode2.test", "rcode5a.test",
                             "mixed.test", "localhost", "192.0.2.1", "255.255.255.255", "256.0.0.1", "1.2.3", "::1",
                             "2001:db8::1", "fe80::1%1", "::1/64", "[::1]", "::ffff:192.0.2.1"})
            same(raw.resolve(name, static_cast<int>(f)).get(), text(channel.resolve(name, f).get()),
                 std::string("resolve ") + name);
        same(Raw(server.address(), 250, 1).resolve("silent.test", static_cast<int>(f)).get(),
             text(open(server.address(), 250ms, 1).resolve("silent.test", f).get()), "resolve silent.test");
    }

    Channel channel = open(server.address());
    cares::Host host = cares::orThrow(channel.resolve("alias.test", Family::ipv4).get());
    assert(host.canonicalName == "end.test" && host.addresses.size() == 1);
    assert(host.addresses[0].ip == "192.0.2.1" && host.addresses[0].family == Family::ipv4);
    assert(host.addresses[0].ttl == 10s); // difference 6: the first CNAME ends before the address (30 s)
    host = cares::orThrow(channel.resolve("unordered.test", Family::ipv4).get());
    assert(host.canonicalName == "middle.test" && host.addresses[0].ttl == 10s); // the last CNAME, as in C
    host = cares::orThrow(channel.resolve("both.test").get());
    assert(host.canonicalName == "both.test" && host.addresses.size() == 2);
    host = cares::orThrow(channel.resolve("2001:db8::1").get());
    assert(host.canonicalName == "2001:db8::1" && host.addresses[0].family == Family::ipv6);
    assert(channel.resolve("nowhere.test").get().error().code == errc::not_found);
    assert(open(server.address(), 250ms, 1).resolve("silent.test").get().error().code == errc::timeout);
}

void testOptions(Server& server)
{
    // Good and bad lists: the same verdict as in C.
    for (const char* list : {"127.0.0.1", "127.0.0.1:1", "[::1]:53", "::1", " 127.0.0.1 , ::1 ", "dns://127.0.0.1:99", ",",
                             "127.0.0.1:0", "127.0.0.1:65535", "127.0.0.1:65536", "127.0.0.1:", "[::1", "x", "localhost",
                             "127.0.0.1,x", "1.2.3", "127.0.0.1:53x", "fe80::1", "fe80::1%nosuchinterface"}) {
        ares_channel_t* c = nullptr;
        ares_options o{};
        assert(ares_init_options(&c, &o, ARES_OPT_EVENT_THREAD) == ARES_SUCCESS);
        const int status = ares_set_servers_csv(c, list);
        ares_destroy(c);
        const auto r = Channel::create(options(list));
        same(status ? errorText(status) : "ok", r ? "ok" : failure(r), std::string("servers ") + list);
    }
    assert(Channel::create(options("x")).error().code == errc::bad_string);
    assert(Channel::create(options(std::string("127.0.0.1\0", 10))).error().code == errc::bad_string); // difference 1
    // A list with no usable server is taken, as in C, and the questions fail.
    same(Raw(",").query("a.test", 1).get(), text(open(",").query("a.test", RecordType::A).get()), "no server");
    assert(open(",").query("a.test", RecordType::A).get().error().code == errc::no_server);

    // tries: how often the server hears the question. 0 and less: the default, as in C.
    for (const int tries : {1, 2}) {
        const std::string name = "counted.test";
        const int before = server.questions(name);
        assert(open(server.address(), 1ms, tries).query(name, RecordType::A).get().error().code == errc::timeout);
        assert(server.questions(name) - before == tries);
    }
    { // Timeouts up to 5 s count too: 250 ms is over long before 5 s, and does not end with it.
        Channel slow = open(server.address(), 5s, 1), fast = open(server.address(), 250ms, 1);
        const auto late = slow.query("silent.test", RecordType::A);
        assert(fast.query("silent.test", RecordType::A).get().error().code == errc::timeout);
        assert(late.wait_for(500ms) == std::future_status::timeout);
    }
    for (const auto timeout : {std::chrono::milliseconds::min(), -1ms, 0ms, std::chrono::milliseconds::max()})
        for (const int tries : {INT_MIN, 0, INT_MAX})
            assert(open(server.address(), timeout, tries).query("a.test", RecordType::A).get());

    // A port where nobody listens. (Taken from the system and closed again.)
    sockaddr_in address;
    closeSocket(udpSocket(address));
    const std::string closed = "127.0.0.1:" + std::to_string(ntohs(address.sin_port));
    const auto r = open(closed).query("a.test", RecordType::A).get();
    same(Raw(closed).query("a.test", 1).get(), text(r), "closed port");
    // The second server answers when the first one is silent or absent.
    assert(open(closed + "," + server.address()).query("a.test", RecordType::A).get());
}

// ---- Callbacks: how often, from where, and what they may do

struct Counter { // of the callbacks of one request
    std::atomic<int> calls{0}, status{-1};
    std::atomic<Clock::time_point> ended{Clock::time_point()};
    template <class T>
    cares::Callback<T> callback()
    {
        return [this](const cares::Result<T>& r) {
            status = r ? 0 : r.error().code.value();
            ended = Clock::now();
            ++calls;
        };
    }
};

// Silent questions, to be ended by something else.
void ask(Channel& channel, std::vector<Counter>& counters)
{
    for (std::size_t i = 0; i < counters.size(); ++i)
        if (i % 2)
            channel.resolve("silent.test", Family::any, counters[i].callback<cares::Host>());
        else
            channel.query("silent.test", RecordType::A, counters[i].callback<Records>());
}

void expectAll(const std::vector<Counter>& counters, errc code)
{
    for (const Counter& c : counters)
        assert(c.calls == 1 && c.status == static_cast<int>(code));
}

void testEndOfRequests(Server& server)
{
    { // cancel, as C
        Raw raw(server.address());
        auto a = raw.query("silent.test", 1);
        auto b = raw.resolve("silent.test", AF_UNSPEC);
        raw.cancel();
        Channel channel = open(server.address(), 1h);
        std::vector<Counter> counters(20);
        ask(channel, counters);
        auto c = channel.query("silent.test", RecordType::A);
        auto d = channel.resolve("silent.test");
        channel.cancel();
        expectAll(counters, errc::cancelled);
        same(a.get(), text(c.get()), "cancel query");
        same(b.get(), text(d.get()), "cancel resolve");
        channel.cancel(); // nothing to cancel
        assert(channel.query("a.test", RecordType::A).get()); // still works
    }
    { // destroy, as C
        auto raw = std::make_unique<Raw>(server.address());
        auto a = raw->query("silent.test", 1);
        auto b = raw->resolve("silent.test", AF_UNSPEC);
        raw.reset();
        std::vector<Counter> counters(20);
        std::future<cares::Result<Records>> c;
        std::future<cares::Result<cares::Host>> d;
        {
            Channel channel = open(server.address(), 1h);
            ask(channel, counters);
            c = channel.query("silent.test", RecordType::A);
            d = channel.resolve("silent.test");
        }
        expectAll(counters, errc::destruction);
        same(a.get(), text(c.get()), "destroy query");
        same(b.get(), text(d.get()), "destroy resolve");
    }
    { // moves
        std::vector<Counter> first(4), second(4);
        Channel a = open(server.address(), 1h), b = open(server.address(), 1h);
        ask(a, first);
        ask(b, second);
        a = std::move(b); // closes the old a
        expectAll(first, errc::destruction);
        for (const Counter& c : second)
            assert(c.calls == 0);
        assert(a.query("a.test", RecordType::A).get());
        assert(b.query("a.test", RecordType::A).get().error().code == errc::destruction); // NOLINT: moved from
        assert(b.resolve("192.0.2.1").get().error().code == errc::destruction);
        b.cancel();
        Channel& self = a;
        a = std::move(self);
        assert(a.query("mx.test", RecordType::MX).get());
        const Channel c = std::move(a);
        for (const Counter& s : second)
            assert(s.calls == 0);
        static_assert(!std::is_copy_constructible_v<Channel> && std::is_nothrow_move_constructible_v<Channel>);
    }
    { // nobody wants the answer
        Channel channel = open(server.address());
        channel.query("a.test", RecordType::A, nullptr);
        channel.resolve("a..b", Family::any, nullptr);
        channel.query(std::string_view("\0", 1), RecordType::A, nullptr);
    }
}

void testThreads(Server& server)
{
    Channel channel = open(server.address());
    const auto where = [&](const char* name) {
        std::promise<std::thread::id> p;
        std::atomic<bool> set{false};
        channel.query(name, RecordType::A, [&](const auto&) {
            p.set_value(std::this_thread::get_id());
            set = true;
        });
        const auto id = p.get_future().get();
        while (!set) // `p` must outlive set_value
            std::this_thread::yield();
        return id;
    };
    const auto self = std::this_thread::get_id();
    const auto worker = where("ttl.test");
    assert(worker != self);
    assert(where("nowhere.test") == worker);
    assert(where("a..b") == self);     // refused at once
    assert(where("ttl.test") == self); // from the cache

    // Never two callbacks at once, also when the wrapper refuses the name (difference 1).
    std::atomic<bool> inside{false}, asking{false};
    channel.query("both.test", RecordType::A, [&](const auto&) {
        inside = true;
        while (!asking)
            std::this_thread::yield();
        std::this_thread::sleep_for(20ms);
        inside = false;
    });
    while (!inside)
        std::this_thread::yield();
    asking = true;
    bool overlapped = true;
    channel.query(std::string_view("a\0b", 3), RecordType::A, [&](const auto& r) {
        assert(!r && r.error().code == errc::bad_name);
        overlapped = inside;
    });
    assert(!overlapped);

    // Questions from callbacks: 50 in a row, each from the answer of the one before.
    std::promise<void> done;
    int left = 50;
    std::function<void(cares::Result<Records>)> next = [&](const cares::Result<Records>& r) {
        assert(!r && r.error().code == errc::not_found);
        if (left-- == 0)
            done.set_value();
        else
            channel.query("n" + std::to_string(left) + ".test", RecordType::A, next);
    };
    channel.query("n.test", RecordType::A, next);
    done.get_future().get();

    // cancel() from a callback ends the others, not the ones that their callbacks start.
    std::vector<Counter> counters(10);
    Counter late;
    std::promise<void> cancelled;
    channel.query("silent.test", RecordType::A, [&](const auto& r) {
        assert(!r && r.error().code == errc::cancelled);
        channel.query("mx.test", RecordType::MX, late.callback<Records>());
    });
    ask(channel, counters);
    channel.query("only4.test", RecordType::A, [&](const auto& r) {
        assert(r);
        channel.cancel();
        expectAll(counters, errc::cancelled);
        cancelled.set_value();
    });
    cancelled.get_future().get();
    while (late.calls == 0)
        std::this_thread::yield();
    assert(late.calls == 1 && late.status == 0);
}

// A callback called by cancel() destroys the Channel. Runs first, when c-ares has nothing else allocated.
void testDestroyInCancel(Server& server)
{
    for (int i = 0; i < 20; ++i) {
        assert(live == 0);
        std::vector<Counter> counters(50);
        auto channel = std::make_unique<Channel>(open(server.address(), 1h));
        int calls = 0;
        channel->query("silent.test", RecordType::A, [&](const auto& r) {
            assert(r.error().code == errc::cancelled);
            ++calls;
            channel.reset();
            expectAll(counters, errc::destruction);
        });
        ask(*channel, counters);
        channel->cancel();
        assert(calls == 1 && !channel);
        expectAll(counters, errc::destruction); // and nobody twice
        assert(live == 0); // all gone, not left to a new thread for each request
    }
}

// A callback destroys the Channel: on its thread, inside a method and as its last owner.
void testDestroyInCallback(Server& server)
{
    for (int i = 0; i < 100; ++i) {
        std::vector<Counter> counters(6);
        std::promise<void> done;
        auto channel = std::make_unique<Channel>(open(server.address(), 1h));
        const auto destroy = [&](const auto&) {
            // Not yet: with the thread of c-ares this may run before the questions below are asked.
            channel.reset();
            expectAll(counters, errc::destruction); // all have been told when ~Channel returns
            done.set_value();
        };
        for (int k = 0; k < 5; ++k) // ended and gone: nobody may touch them again
            assert(channel->resolve("192.0.2.1").get());
        ask(*channel, counters);
        switch (i % 5) {
        case 0: channel->query("a.test", RecordType::A, destroy); break; // the thread of the Channel
        case 1: channel->query("a..b", RecordType::A, destroy); break;   // this thread, inside query()
        case 2: channel->resolve("192.0.2.1", Family::any, destroy); break;
        case 3: // this thread, inside a method called by a callback on the thread of the Channel
            channel->query("a.test", RecordType::A, [&](const auto&) { channel->query("a..b", RecordType::A, destroy); });
            break;
        case 4: // after such a method
            channel->query("a.test", RecordType::A, [&](const auto& r) {
                channel->query("a..b", RecordType::A, nullptr);
                destroy(r);
            });
            break;
        }
        done.get_future().get();
        assert(!channel);
    }

    for (int i = 0; i < 20; ++i) { // the callback is the last owner
        std::promise<void> done;
        {
            const auto channel = std::make_shared<Channel>(open(server.address(), 1h));
            const char* name = i % 2 ? "a.test" : "a..b";
            channel->query(name, RecordType::A, [channel, &done](const auto&) {
                channel->cancel(); // over before the Channel ends: it must not count as "in cancel()" then
                done.set_value();
            });
            channel->query(name, RecordType::A, [channel](const auto&) {}); // fits into std::function itself
        }
        done.get_future().get();
    }

    for (int i = 0; i < 20; ++i) { // the callback of one Channel destroys another
        std::vector<Counter> counters(4);
        std::promise<void> done;
        auto other = std::make_unique<Channel>(open(server.address(), 1h));
        ask(*other, counters);
        Channel channel = open(server.address());
        channel.query("a.test", RecordType::A, [&](const auto&) {
            other.reset();
            expectAll(counters, errc::destruction);
            done.set_value();
        });
        done.get_future().get();
    }
}

// Difference 5: a callback that asks again while the Channel is being destroyed gets its answer.
void testAskWhileDestroyed(Server& server)
{
    std::optional<Channel> owner(open(server.address(), 1h));
    Channel* const channel = &*owner; // reset() empties `owner` before it runs ~Channel
    int calls = 0;
    std::function<void(cares::Result<Records>)> again = [&](const cares::Result<Records>& r) {
        assert(!r && r.error().code == errc::destruction);
        if (++calls < 10)
            channel->query("a.test", RecordType::A, again);
        channel->cancel();
    };
    channel->query("silent.test", RecordType::A, again);
    owner.reset();
    assert(calls == 10);
}

// Many threads ask, one cancels, then the Channel goes away: every request ends exactly once.
void testStress(Server& server)
{
    for (int round = 0; round < 10; ++round) {
        std::vector<Counter> counters(400);
        {
            Channel channel = open(server.address(), 1h);
            std::vector<std::thread> threads;
            for (std::size_t t = 0; t < 4; ++t)
                threads.emplace_back([&, t] {
                    const char* names[] = {"a.test", "silent.test", "nowhere.test", "a..b", "192.0.2.1"};
                    for (std::size_t i = t; i < counters.size(); i += 4) {
                        const char* name = names[(i / 4) % 5];
                        if (i % 8 < 4)
                            channel.query(name, RecordType::A, counters[i].callback<Records>());
                        else // starts another request from its callback
                            channel.resolve(name, Family::ipv4, [&, i](const cares::Result<cares::Host>&) {
                                channel.query("a.test", RecordType::A, counters[i].callback<Records>());
                            });
                    }
                });
            if (round % 2)
                channel.cancel();
            for (std::thread& t : threads)
                t.join();
        }
        for (const Counter& c : counters)
            assert(c.calls == 1);
    }
}

// No memory for the C++ objects: either the method throws and the callback is not called, or it is, once.
void testBadAlloc(Server& server)
{
    Channel channel = open(server.address());
    assert(channel.query("txt.test", RecordType::TXT).get()); // from now on in the cache: answered in the method
    int thrown = 0, told = 0;
    for (int n = 0;; ++n) {
        int calls = 0;
        std::error_code code;
        cares::Callback<Records> callback = [&](const cares::Result<Records>& r) {
            failNew = -1;
            ++calls;
            if (!r)
                code = r.error().code;
        };
        failNew = n;
        try {
            channel.query("txt.test", RecordType::TXT, std::move(callback));
            failNew = -1;
            assert(calls == 1);
            if (!code)
                break;
            assert(code == errc::no_memory);
            ++told;
        } catch (const std::bad_alloc&) {
            failNew = -1;
            assert(calls == 0);
            ++thrown;
        }
    }
    assert(thrown > 0 && told > 3);
}

void testErrors()
{
    for (int status = -1; status < 30; ++status)
        assert(cares::category().message(status) == ares_strerror(status));
    assert(std::string(cares::category().name()) == "c-ares");
    assert(cares::make_error_code(errc::not_found).value() == ARES_ENOTFOUND);
    assert(std::error_code(errc::timeout) != std::error_code(errc::not_found));
    try {
        cares::orThrow(cares::parse({}));
        assert(false);
    } catch (const std::system_error& e) {
        assert(e.code() == errc::format_error);
        assert(std::string(e.what()) == ares_strerror(ARES_EFORMERR));
    }
}

#ifdef _WIN32
// Before main() calls WSAStartup: a Channel does it by itself, and undoes it.
void testWinsock()
{
    const auto works = [] {
        const SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s != INVALID_SOCKET)
            closesocket(s);
        return s != INVALID_SOCKET;
    };
    assert(!works());
    {
        const auto channel = Channel::create();
        assert(works() == channel.has_value()); // no channel without threads in c-ares
    }
    assert(!works());
}
#endif

// The child process: an exception leaves a callback, on this thread or on the thread of the Channel.
int throwInCallback(const std::string& mode)
{
    Server server;
    Channel channel = open(server.address());
    try {
        const auto callback = [](const auto&) {
            std::set_terminate([] { std::_Exit(42); }); // here, as MSVC has one handler for each thread
            throw std::runtime_error("from a callback");
        };
        channel.query(mode == "--throw-here" ? "a..b" : "a.test", RecordType::A, callback);
        channel.query("silent.test", RecordType::A).wait();
    } catch (...) {
        return 1; // it came through C
    }
    return 2; // it was swallowed
}

} // namespace

int main(int argc, char** argv)
{
#ifdef _MSC_VER // a failed assert prints and exits instead of opening a dialog
    _set_error_mode(_OUT_TO_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif
    assert(ares_library_init_mem(ARES_LIB_INIT_ALL, countedMalloc, countedFree, countedRealloc) == ARES_SUCCESS);
#ifdef _WIN32
    if (argc == 1)
        testWinsock();
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0); // for the server and the raw channels; the wrapper has its own
#endif
    if (argc > 1)
        return throwInCallback(argv[1]);

    testErrors();
    testParse();
    if (!ares_threadsafety()) { // c-ares built with CARES_THREADS=OFF
        const auto r = Channel::create();
        assert(!r && r.error().code == errc::not_implemented && r.error().message != r.error().code.message());
        std::printf("no threads: only parse() tested\n");
        return 0;
    }
    {
        Server server;
        testDestroyInCancel(server);
        // Long timeouts run in the background; checked below by when they ended, not by when this thread looks.
        Counter eight;
        std::vector<Counter> doubled(20);
        Raw rawEightSeconds(server.address(), 8000, 1);
        Channel eightSeconds = open(server.address(), 8s, 1), twoRounds = open(server.address(), 5001ms, 2);
        const auto asked = Clock::now();
        eightSeconds.query("silent.test", RecordType::A, eight.callback<Records>());
        auto rawTimeout = rawEightSeconds.query("silent.test", 1);
        ask(twoRounds, doubled);

        testQueries(server);
        testResolve(server);
        testOptions(server);
        testEndOfRequests(server);
        testThreads(server);
        testDestroyInCallback(server);
        testAskWhileDestroyed(server);
        testStress(server);
        if (canFailNew)
            testBadAlloc(server);
        for (const char* mode : {" --throw-here", " --throw-there"}) {
            const int r = std::system(("\"" + std::string(argv[0]) + "\"" + mode).c_str());
            assert(r == 42 || r == 42 * 256); // std::terminate; POSIX has the exit code in the second byte
        }

        // Difference 3: 8 seconds are 8 seconds, and C has given up after 5.
        while (eight.calls == 0)
            std::this_thread::sleep_for(1ms);
        assert(eight.status == ARES_ETIMEOUT && eight.ended.load() - asked > 7500ms);
        assert(rawTimeout.wait_for(0s) == std::future_status::ready && isError(rawTimeout.get(), ARES_ETIMEOUT));
        // Above 5 s too the second round is longer than the first, by a random part: they do not all end at once.
        while (std::all_of(doubled.begin(), doubled.end(), [](const Counter& c) { return c.calls == 0; }))
            std::this_thread::sleep_for(1ms);
        std::this_thread::sleep_for(500ms);
        std::vector<Clock::time_point> ends;
        for (const Counter& c : doubled)
            ends.push_back(c.calls ? c.ended.load() : Clock::now());
        assert(*std::max_element(ends.begin(), ends.end()) - *std::min_element(ends.begin(), ends.end()) > 300ms);
    }
    while (live != 0) // channels destroyed by their callbacks end on another thread; a leak hangs here
        std::this_thread::sleep_for(1ms);

    std::printf("%d comparisons with C, %d of them errors\n", compared, errors);
    return 0;
}
