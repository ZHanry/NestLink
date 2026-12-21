#pragma once
#include "hub.hpp"
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <chrono>
#include <deque>
#include <set>

namespace nl {
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
namespace ws = beast::websocket;
using namespace std::chrono_literals;
using asio::awaitable;
using asio::use_awaitable;
using Tcp = asio::ip::tcp;
using Stream = beast::tcp_stream;
using Socket = ws::stream<Stream, false>;
using Request = http::request<http::empty_body>;
using Clock = std::chrono::steady_clock;

struct Bridge;
struct Mapping;

struct Visit {
    string route;
    Clock::time_point until;
};

struct Server {
    asio::io_context io{1};
    asio::thread_pool passwords{1};
    Store db;
    string domain, gateway;
    int port_number;
    Hub hub;
    std::map<string, std::pair<string, string>> files;
    std::map<string, std::weak_ptr<Bridge>> streams;
    std::map<string, std::shared_ptr<Mapping>> mappings;
    bool start_mapping(const Route& route);
    std::map<string, std::deque<Clock::time_point>> limits;
    std::map<string, Visit> visits;
    awaitable<bool> authorize(Stream& client, beast::flat_buffer& buffer,
                              http::request_parser<http::empty_body>& parser, const Route& route);
    void clear_visits(const string& id);
    size_t connections{}, in_auth{};
    explicit Server(const Json& config);
    awaitable<void> listen();
    awaitable<void> binding();
    awaitable<void> resolve_stun();
    awaitable<void> maintenance();
    awaitable<void> accept(Stream client);
    awaitable<Json> account_api(string path, Json body, string token);
    bool allowed(const string& source);

    void control(Socket&& socket);
    awaitable<void> public_http(Stream client, Request request, beast::flat_buffer buffer, Route route);
    awaitable<void> bridge(Socket link);
    void cancel_routes(const string& id);
};

awaitable<void> reply(Stream& client, http::status status, string data, string type = "application/json");
void close(Stream& stream);
} // namespace nl
