#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN // else <windows.h> brings the old winsock.h, which cannot live with c-ares
#include <windows.h> // without NOMINMAX on purpose: its min/max macros must not break cares.hpp
#endif
#include <cares.hpp>

int main()
{
    auto channel = cares::Channel::create();
    if (!channel)
        return 1;
    const auto good = channel->resolve("192.0.2.1").get(); // an address: no server is asked
    const auto bad = channel->query("a..b", cares::RecordType::A).get();
    const auto noAnswer = cares::parse({});
    return good && good->addresses.size() == 1 && good->addresses[0].ip == "192.0.2.1" && !bad &&
                   bad.error().code == cares::errc::bad_name && !noAnswer
               ? 0
               : 1;
}
