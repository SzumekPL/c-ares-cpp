<p align="center">
  <img width="541" src="docs/logo.svg" alt="c-ares-cpp: async dns for modern C++">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B-17%20%7C%2023-f59e0b?style=flat-square" alt="C++17 and C++23">
  <img src="https://img.shields.io/badge/c--ares-1.34.9-f87171?style=flat-square" alt="c-ares 1.34.9">
  <img src="https://img.shields.io/badge/wrapper-one%20header-0ea5e9?style=flat-square" alt="the wrapper is one header">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3fb950?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-api">API</a> ·
  <a href="#-errors">Errors</a> ·
  <a href="#-differences-from-the-c-api">Differences from C</a>
</p>

<h1></h1>

<img align="right" width="50%" src="docs/typed.svg" alt="The same job: 34 lines in C, 5 with c-ares-cpp">

**The c-ares you know, without the pain of C.**

A small C++17/C++23 wrapper for [c-ares](https://c-ares.org) 1.34.9, the C library for asynchronous DNS questions.

- **Easy:** the answer comes as a `std::future` or goes to your callback.
- **Safe:** the channel closes itself and has its own thread, and every question is answered exactly once.
- **Clear:** errors are values (`std::expected`), or exceptions with `cares::orThrow`.
- **Small:** one header, C++17 or C++23.
- **Tested:** 26073 comparisons with the C library, on its own DNS server.

<br clear="right">

## 🚀 Quick start

### Step 1. Add it to your project

<details>
<summary><b>As a subfolder</b></summary>
<br>

```cmake
add_subdirectory(c-ares-cpp)
target_link_libraries(my_app PRIVATE c-ares_cpp::c-ares_cpp)
```

</details>

<details>
<summary><b>As an installed package</b></summary>
<br>

First `cmake --install build --prefix <folder>`, then:

```cmake
find_package(c-ares_cpp CONFIG REQUIRED) # with -DCMAKE_PREFIX_PATH=<folder>
target_link_libraries(my_app PRIVATE c-ares_cpp::c-ares_cpp)
```

The install puts the c-ares headers, the two C++17 headers and the C library in `c-ares_cpp` subfolders, so nothing overwrites the files of a system c-ares.

</details>

### Step 2. Use it

```cpp
#include <cares.hpp>
#include <cstdio>

int main()
{
    auto channel = cares::Channel::create();
    if (!channel) {
        std::fprintf(stderr, "create: %s\n", channel.error().message.c_str());
        return 1;
    }

    auto host = channel->resolve("example.com").get(); // waits for the answer
    if (!host) {
        if (host.error().code == cares::errc::not_found)
            std::fprintf(stderr, "there is no such name\n");
        else
            std::fprintf(stderr, "resolve: %s\n", host.error().message.c_str());
        return 1;
    }
    for (const cares::Address& a : host->addresses)
        std::printf("%s (TTL %lld s)\n", a.ip.c_str(), static_cast<long long>(a.ttl.count()));
}
```

With a callback, without waiting, and with your own settings:

```cpp
cares::Options options;
options.servers = "1.1.1.1,[2606:4700:4700::1111]:53";
options.timeout = std::chrono::seconds(1);
options.tries = 2;
cares::Channel channel = cares::orThrow(cares::Channel::create(options)); // throws std::system_error

channel.query("example.com", cares::RecordType::MX, [](cares::Result<std::vector<cares::Record>> records) {
    if (!records)
        return; // records.error()
    for (const cares::Record& r : *records)
        if (const auto* mx = std::get_if<cares::MX>(&r.data))
            std::printf("%u %s\n", static_cast<unsigned>(mx->preference), mx->exchange.c_str());
});
```

## 📖 API

| Call | What it does |
|---|---|
| `cares::Channel::create(options = {})` | Creates a c-ares channel with its own thread (`ares_init_options` with `ARES_OPT_EVENT_THREAD`). |
| `cares::Options` | `servers` (text as in `ares_set_servers_csv`, empty: the servers of the system), `timeout` and `tries` (0: the setting of the system, but `timeout` at most 5 s, and when there is none, 2 s and 3 tries). |
| `Channel::resolve(name, family = any)` | The IPv4 and IPv6 addresses of a name (`ares_getaddrinfo`): from the `hosts` file or from DNS, with the search domains of the system. Returns `std::future<Result<Host>>`. |
| `Channel::resolve(name, family, callback)` | The same, `callback` gets the result. |
| `Channel::query(name, type)` | Records of the given type for exactly this name (`ares_query_dnsrec`). Returns `std::future<Result<std::vector<Record>>>`. |
| `Channel::query(name, type, callback)` | The same, `callback` gets the result. |
| `Channel::cancel()` | Ends all waiting questions with the error `cancelled`. |
| `cares::parse(packet)` | Records from a raw DNS answer (`ares_dns_parse`), e.g. from DNS over HTTPS. The result is the same as `query` would give for this answer. An answer cut by the server (the TC flag) is the error `bad_response`. |
| `cares::Host` | `canonicalName` (from the last CNAME record in the answer, as in C; servers give the chain in order, so this is its end) and `addresses`: `ip` as text, `family`, `ttl`. The best address is the first one (RFC 6724). |
| `cares::Record` | `name`, `ttl` and `data`: a `std::variant` with `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR`, `SRV`. |
| `cares::Callback<T>` | `std::function<void(Result<T>)>`. An empty one means that nobody waits for the result. |
| `cares::Result<T>` | `cares::expected<T, cares::Error>` |
| `cares::expected`, `cares::span` | `std::expected` and `std::span` when the standard library has them (C++23, C++20); in C++17 `tl::expected` and `nonstd::span` (span-lite) with almost the same interface. |
| `cares::orThrow(result)` | Returns the value or throws `std::system_error` with the same code. |

<details>
<summary><b>Good to know: threads, names from servers, times</b></summary>
<br>

- `Channel` closes the channel itself. You can move it, but you cannot copy it. You can use its methods from many threads at the same time, but nobody else can use it while you move or destroy it.
- `query` can also return the CNAME records that lead to the one you want, so check the type with `std::get_if`.
- **Names in an answer come from the server, and anything can be in them.** c-ares writes bytes that cannot be printed as `\DDD`, and special characters with `\` before them, and checks nothing more. `TXT` has raw bytes. Check them before they go to a command, SQL or HTML.
- **The channel remembers answers** as long as the TTL allows (at most an hour). Then the result comes at once.
- `timeout` is for the first answer of a server, and it is at least 250 ms. After that c-ares fits the time to the speed of the server itself, and in each next round it waits up to two times longer.

</details>

## 📞 Callbacks

- **Every question calls its callback exactly once**: with a result, with an error (also when c-ares rejects the name at once), at `cancel()` and when the channel is destroyed. When the destructor returns, all callbacks have already run.
- The callbacks of one channel run one after another, never two at the same time. They run in the thread of the channel, or inside `resolve`, `query`, `cancel` and the destructor, in the thread that called it (a wrong name, an answer from memory, cancelling).
- During this time other threads wait in the methods of the channel. So a callback should be short. It must not wait for a `future` from the same channel, and you must not call the methods while you hold a lock that the callback also takes: this is a deadlock.
- A callback can ask a new question, call `cancel()` and destroy the channel. Do not repeat the question in it after every error without thinking: some errors (`bad_name`, `destruction`) come at once, so this is an endless loop.
- A callback called by the destructor must not reach the channel through a `std::unique_ptr` or a `std::optional` that is destroying it: they are already empty.
- **An exception that leaves a callback ends the program** with `std::terminate`, just like in `std::thread`.

## 🚨 Errors

`result.error()` is `cares::Error { std::error_code code; std::string message; }`. `code` has the value of `ARES_*` from C and the category `cares::category()` with the name `"c-ares"`. Compare it with `cares::errc`: `e.code == cares::errc::timeout`. `message` is the text from `ares_strerror`. `cares::orThrow` throws `std::system_error(code)`.

| `cares::errc` | When |
|---|---|
| `not_found` | the name does not exist (NXDOMAIN) |
| `no_data` | the name exists, but there is no record of this type |
| `timeout` | no server answered in time |
| `connection_refused` | nobody listens at the address of the server |
| `server_failure`, `refused`, `not_implemented`, `format_error` | the server reported such an error (SERVFAIL, REFUSED, NOTIMP, FORMERR) |
| `bad_response` | the answer is damaged; `parse`: also cut (the TC flag), then ask again over TCP |
| `bad_name` | a wrong name in the question or in the answer |
| `cancelled` | `cancel()` |
| `destruction` | the channel is being destroyed or was moved |
| `no_server` | there is no server in the list that can be used |
| `bad_string` | `create`: wrong text in `servers` |
| `not_implemented` | also `create` when c-ares was built without threads (`CARES_THREADS=OFF`) |
| `format_error` | also `parse`: an empty packet or more than 65535 bytes |
| `no_memory` | c-ares did not get memory, or there was none for the result of the question |

The other values of `cares::errc` are there to make it complete.

## 🔍 Differences from the C API

The wrapper returns exactly the same as the C API. The test starts its own DNS server on 127.0.0.1 and asks the same questions through c-ares and through the wrapper: in 26073 comparisons (17883 of them are errors) the result must be the same. The server answers correctly, says nothing, reports each of the codes 1–15, sends packets that are cut, random, with a foreign number or with a foreign question. `parse` gets packets cut in every place, with every byte damaged in four ways, and random ones. The test does not use the internet. The differences are there on purpose:

<details>
<summary><b>Show all 7 differences</b></summary>
<br>

1. **A zero byte in a name or in `servers`** is an error (`bad_name`, `bad_string`). C would use only the part before it.
2. **An answer without any record that fits in `Record`** is `no_data`. C reports success. Records of other types, and of classes other than IN, are skipped.
3. **A `timeout` over 5 s works.** C shortens it to 5 s without a warning until you also set `maxtimeout`.
4. **A callback can destroy its own channel.** In C `ares_destroy` then waits for its own thread and never ends. The wrapper ends the questions at once and gives the closing of the channel to a separate thread.
5. **Every question gets a callback**, also one asked in a callback while the channel is being destroyed (C sometimes skips it), and on a channel after a move: the error `destruction`.
6. **The `ttl` of an address includes the CNAME records** that lead to it: it is the shortest of the times. C gives them separately, and they are not in `Host`.
7. **`parse` reports an answer cut by the server** (the TC flag) as `bad_response`. C gives what did fit and leaves the check of the flag to the caller. When such an answer comes over UDP, `query` asks again over TCP itself.

</details>

## 🔧 For developers

<details>
<summary><b>Build and test</b></summary>
<br>

You need CMake 3.24 or newer and a compiler with C++17 or newer. CMake downloads c-ares with FetchContent (git, the release tag from the first `GIT_TAG` in `CMakeLists.txt`) and builds a static library from its own CMake project, without tools and tests. It also downloads two headers that replace missing types in C++17: [tl::expected](https://github.com/TartanLlama/expected) v1.3.1 and [span-lite](https://github.com/martinmoene/span-lite) v0.11.0. C++23 does not use them.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
```

```powershell
cmake --build build --config Release
```

```powershell
ctest --test-dir build -C Release --output-on-failure
```

**Windows:** c-ares includes `<winsock2.h>` and `<windows.h>`. If your file includes `<windows.h>` before `cares.hpp`, define `WIN32_LEAN_AND_MEAN` before it (if not, the header stops the compilation with a message that says this). `cares.hpp` defines `NOMINMAX`. The channel starts Winsock itself, you do not need to call `WSAStartup`.

</details>

<details>
<summary><b>CI</b></summary>
<br>

- **CI** (`.github/workflows/ci.yml`) builds the project and runs the tests on every push to `main` and every PR: GCC and Clang on Ubuntu, MSVC on Windows, in Debug and Release (C++23), GCC in C++17, and GCC with ASan and UBSan (leaks, double free, access outside a buffer, undefined behavior). After the tests it installs the package and builds `test/consumer` with `find_package`, like another project would.
- **Upstream** (`.github/workflows/upstream.yml`) checks every Monday if there is a newer c-ares release tag. If yes, it updates the first `GIT_TAG`, builds, runs the tests and opens an issue `Upstream <tag>: tests passed/failed` with the result and a ready change for `CMakeLists.txt` (one issue for each release). You can also start it by hand (Actions → Upstream → Run workflow).

</details>

## 🚧 Limits

- Not supported: your own event loop, your own sockets, notifications about the state of servers, sort lists, EDNS options, building DNS packets, reverse questions by address (you can ask for the `PTR` of the name `1.2.0.192.in-addr.arpa`), and a port and a service in `resolve`.
- `Record` knows 8 types of records. Others (SOA, CAA, HTTPS, TLSA…) are skipped.
- Answers are not checked with DNSSEC, and normal DNS is not encrypted.
- If a callback destroys the channel, the c-ares thread ends a moment after the destructor returns. When the system cannot create a new thread, the channel stays in memory.
- When there is no memory for the question itself, `resolve` and `query` throw `std::bad_alloc`, and the callback is not called.

## 📄 License

c-ares uses the MIT license (file `LICENSE.md` in the c-ares source) and is linked statically here. The wrapper itself uses the MIT license (file `LICENSE`). The two C++17 headers installed with the package have their own licenses: tl::expected CC0, span-lite Boost Software License 1.0.

---

🤖 AI model used: Claude Opus 5.6 eXtra
