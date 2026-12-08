#pragma once
#include <string>
#include "web.hpp"

web::Json load_web_report(const std::string& path);
int check_policy(const std::string& path, const std::string& policy);
void show_shodan(const std::string& ip, const std::string& snapshot, const std::string& record);
void compare_reports(const std::string& before, const std::string& after);
