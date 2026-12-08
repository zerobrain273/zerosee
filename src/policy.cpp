#include "observations.hpp"
#include "web.hpp"

#include <yaml.h>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>

namespace {
using Rules = std::map<std::string, std::set<std::string>>;

struct Parser {
    yaml_parser_t parser{};
    Parser() { if (!yaml_parser_initialize(&parser)) throw std::bad_alloc(); }
    ~Parser() { yaml_parser_delete(&parser); }
};
struct Document {
    yaml_document_t document{};
    ~Document() { yaml_document_delete(&document); }
    yaml_node_t& node(int index, yaml_node_type_t type) {
        auto* n = yaml_document_get_node(&document, index);
        if (!n || n->type != type) throw std::invalid_argument("Invalid cookie policy structure");
        return *n;
    }
    std::string scalar(int index) {
        auto& value = node(index, YAML_SCALAR_NODE).data.scalar;
        return {reinterpret_cast<char*>(value.value), value.length};
    }
    int only_key(int index, const char* key) {
        auto& pairs = node(index, YAML_MAPPING_NODE).data.mapping.pairs;
        if (pairs.top - pairs.start != 1 || scalar(pairs.start->key) != key)
            throw std::invalid_argument(std::string("Expected exactly one key: ") + key);
        return pairs.start->value;
    }
};

Rules load_rules(const std::string& path)
{
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    auto length = input.tellg();
    const auto location = web::safe_text(std::filesystem::absolute(path).lexically_normal().string());
    if (!input || length < 0) throw std::invalid_argument("Cannot open policy: " + location);
    if (length == 0) throw std::invalid_argument("Empty policy: " + location);
    if (length > 65536) throw std::invalid_argument("Oversized policy: " + location);
    std::string source(static_cast<size_t>(length), ' ');
    input.seekg(0);
    if (!input.read(source.data(), length)) throw std::invalid_argument("Cannot read policy");
    Parser parser;
    yaml_parser_set_input_string(&parser.parser, reinterpret_cast<const unsigned char*>(source.data()), source.size());
    Document doc;
    if (!yaml_parser_load(&parser.parser, &doc.document)) throw std::invalid_argument("Malformed YAML policy");
    const auto& pairs = doc.node(doc.only_key(1, "cookies"), YAML_MAPPING_NODE).data.mapping.pairs;
    Rules rules;
    for (auto it = pairs.start; it != pairs.top; ++it) {
        auto name = doc.scalar(it->key);
        if (name.empty() || rules.contains(name)) throw std::invalid_argument("Empty or duplicate cookie name");
        auto& required = rules[name];
        const auto& flags = doc.node(doc.only_key(it->value, "required_flags"), YAML_SEQUENCE_NODE).data.sequence.items;
        for (auto f = flags.start; f != flags.top; ++f) {
            auto flag = doc.scalar(*f);
            if ((flag != "HttpOnly" && flag != "Secure") || !required.insert(flag).second)
                throw std::invalid_argument("Unsupported or duplicate required cookie flag");
        }
        if (required.empty()) throw std::invalid_argument("Empty required_flags");
    }
    Document extra;
    if (!yaml_parser_load(&parser.parser, &extra.document) || yaml_document_get_root_node(&extra.document))
        throw std::invalid_argument("Expected a single YAML document");
    if (rules.empty()) throw std::invalid_argument("Empty policy");
    return rules;
}
}

int check_policy(const std::string& path, const std::string& policy)
{
    auto rules = load_rules(policy);
    auto report = load_web_report(path);
    auto& hops = report.at("hops");
    if (hops.empty()) throw std::invalid_argument("Empty report");
    const auto& hop = hops.back();
    const auto status = hop.at("status").get<int>();
    const auto url = hop.at("url").get<std::string>();
    if (report.at("stop_reason") != "complete" || !hop.at("headers_complete").get<bool>()
        || hop.at("error") != "" || status < 200 || status >= 300
        || (url.starts_with("https://") && hop.at("tls").at("state") != "verified")) {
        std::cout << "UNKNOWN " << web::safe_text(url) << " HTTP " << status << " (no complete successful response)\n";
        return 3;
    }
    bool failed = false, unknown = false;
    const auto& cookies = hop.at("cookies");
    if (!cookies.is_array()) throw std::invalid_argument("Invalid cookies in report");
    for (const auto& [name, flags] : rules) {
        bool observed = false, malformed = false;
        for (const auto& cookie : cookies) {
            if (!cookie.at("parsed").get<bool>()) { malformed = true; continue; }
            if (cookie.at("name") != name) continue;
            observed = true;
            std::string missing;
            for (const auto& flag : flags) {
                if (!cookie.at(flag == "Secure" ? "secure" : "http_only").get<bool>()) missing += " " + flag;
            }
            failed |= !missing.empty();
            std::cout << (missing.empty() ? "PASS " : "FAIL ") << web::safe_text(url)
                      << " cookie=" << web::safe_text(name);
            if (!missing.empty()) std::cout << " missing:" << missing;
            std::cout << '\n';
        }
        if (!observed || malformed) {
            unknown = true;
            std::cout << "UNKNOWN cookie=" << web::safe_text(name)
                      << (malformed ? " (unparsed Set-Cookie)" : " (not issued on this response)") << '\n';
        }
    }
    return failed ? 1 : unknown ? 3 : 0;
}
