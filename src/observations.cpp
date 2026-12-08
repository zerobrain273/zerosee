#include "observations.hpp"
#include "web.hpp"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <algorithm>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>

namespace {
using web::Json;

size_t collect(char* data, size_t size, size_t count, void* context) noexcept
{
    auto& body = *static_cast<std::string*>(context);
    if (size != 1 || count > 65536 - body.size()) { return 0; }
    try { body.append(data, count); } catch (...) { return 0; }
    return count;
}

Json read_report(const std::string& path)
{
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    const auto length = input.tellg();
    const auto location = web::safe_text(std::filesystem::absolute(path).lexically_normal().string());
    if (!input || length < 0) throw std::invalid_argument("Cannot open report: " + location);
    if (length == 0) throw std::invalid_argument("Empty report: " + location);
    if (length > 16 * 1024 * 1024) throw std::invalid_argument("Oversized report: " + location);
    std::string data(static_cast<size_t>(length), '\0');
    input.seekg(0);
    if (!input.read(data.data(), length)) { throw std::invalid_argument("Cannot read report"); }
    auto report = Json::parse(data);
    if (report.at("tool") != "zerosee" || report.at("schema_version") != 1 ||
        !report.at("findings").is_array() || !report.at("hops").is_array()) {
        throw std::invalid_argument("Expected a zerosee web report (schema 1)");
    }
    return report;
}

std::map<std::string, int> observations(const Json& report)
{
    std::map<std::string, int> counts;
    for (const auto& hop : report.at("hops")) {
        Json route = {hop.at("url"), hop.at("status"), hop.at("tls").at("state"), hop.value("redirect_target", "")};
        ++counts["hop " + route.dump()];
    }
    for (const auto& finding : report.at("findings")) {
        Json entry = {finding.at("url"), finding.at("id"), finding.at("level"), finding.at("evidence")};
        ++counts["finding " + entry.dump()];
    }
    return counts;
}
}

web::Json load_web_report(const std::string& path) { return read_report(path); }

void compare_reports(const std::string& before, const std::string& after)
{
    const auto old = read_report(before);
    const auto current = read_report(after);
    for (const auto key : {"target", "scope", "connect_ip", "trust_store", "max_redirects"}) {
        if (old.at(key) != current.at(key)) { throw std::invalid_argument(std::string("Different report context: ") + key); }
    }
    auto delta = observations(current);
    for (const auto& [key, count] : observations(old)) { delta[key] -= count; }
    std::cout << "Stop: " << old.at("stop_reason").dump() << " -> " << current.at("stop_reason").dump() << '\n';
    bool changed = false;
    for (const auto& [key, count] : delta) {
        if (!count) { continue; }
        changed = true;
        std::cout << (count > 0 ? "+ " : "- ") << std::abs(count) << " x " << web::safe_text(key) << '\n';
    }
    if (!changed) { std::cout << "No changes in recorded hops or findings.\n"; }
    if (old.at("stop_reason") != "complete" || current.at("stop_reason") != "complete") {
        std::cout << "Partial chain: missing observations do not establish remediation.\n";
    }
}

static long query_internetdb(const std::string& ip, std::string& body)
{
    web::initialize();
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    if (!handle) { throw std::bad_alloc(); }
    const std::string url = "https://internetdb.shodan.io/" + ip;

    auto set = [&](CURLoption option, auto value) {
        if (curl_easy_setopt(handle.get(), option, value) != CURLE_OK) { throw std::runtime_error("Cannot configure InternetDB client"); }
    };
    set(CURLOPT_URL, url.c_str());
    set(CURLOPT_PROTOCOLS_STR, "https");
    set(CURLOPT_TIMEOUT_MS, 5000L);
    set(CURLOPT_WRITEFUNCTION, collect);
    set(CURLOPT_WRITEDATA, &body);
    const auto result = curl_easy_perform(handle.get());
    if (result != CURLE_OK) { throw std::runtime_error(std::string("Shodan InternetDB: ") + curl_easy_strerror(result)); }
    long status = 0;
    curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &status);
    return status;
}

void show_shodan(const std::string& ip, const std::string& snapshot, const std::string& record)
{
    in_addr addr{};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) { throw std::invalid_argument("Expected one IPv4 address"); }
    std::map<int, std::string> measured;
    if (!snapshot.empty()) {
        std::ifstream in(snapshot, std::ios::ate | std::ios::binary);
        auto length = in.tellg();
        if (length <= 0 || length > 4096 * 1024) throw std::invalid_argument("Unreadable or oversized TCP snapshot");
        in.seekg(0);
        Json local = Json::parse(in);
        if (local.at("format") != "zerosee-tcp-1" || local.at("ip") != ip || !local.at("ports").is_array())
            throw std::invalid_argument("TCP snapshot must match requested IP and format");
        for (const auto& row : local.at("ports")) {
            const auto& port = row.at("port");
            auto state = row.at("state").get<std::string>();
            if (!port.is_number_integer() || port < 1 || port > 65535 ||
                (state != "OPEN" && state != "REFUSED" && state != "TIMEOUT" && state != "ERROR")
                || !measured.emplace(port.get<int>(), state).second)
                throw std::invalid_argument("Invalid TCP snapshot row");
        }
    }
    std::string body;
    long status = 200;
    if (record.empty()) {
        status = query_internetdb(ip, body);
    } else {
        std::ifstream input(record, std::ios::ate | std::ios::binary);
        auto length = input.tellg();
        if (length <= 0 || length > 65536) throw std::invalid_argument("Unreadable or oversized InternetDB record");
        body.resize(static_cast<size_t>(length));
        input.seekg(0);
        if (!input.read(body.data(), length)) throw std::invalid_argument("Cannot read InternetDB record");
    }
    if (status == 404) {
        std::cout << "Shodan InternetDB: no record for " << ip << '\n';
        for (const auto& [port,state] : measured) std::cout << port << "  Shodan=NO_RECORD  Local=" << state << '\n';
        return;
    }
    if (status != 200) { throw std::runtime_error("Shodan InternetDB HTTP " + std::to_string(status)); }
    const auto data = Json::parse(body);
    if (data.at("ip") != ip || !data.at("ports").is_array()) { throw std::runtime_error("Invalid InternetDB response"); }
    std::set<int> ports;
    for (const auto& port : data.at("ports")) {
        if (!port.is_number_integer() || port < 1 || port > 65535) { throw std::runtime_error("Invalid InternetDB port"); }
        ports.insert(port.get<int>());
    }
    std::cout << (record.empty() ? "Source: Shodan InternetDB" : "Source: supplied InternetDB record") << " (weekly snapshot)\nIP: " << ip << "\nRecorded ports: " << Json(ports).dump() << '\n';
    if (!snapshot.empty()) {
        for (int port : ports) measured.try_emplace(port, "NOT_CHECKED");
        for (const auto& [port, state] : measured)
            std::cout << port << "  Shodan=" << (ports.contains(port) ? "RECORDED" : "NOT_LISTED")
                      << "  Local=" << state << '\n';
    }
}
