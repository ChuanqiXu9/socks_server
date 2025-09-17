module argparse;
import std.socks;

namespace argparse {

ArgumentParser::ArgumentParser(const std::string &program_name,
                               const std::string &description)
    : program_name_(program_name), program_description_(description) {
    add_argument("help", "h", "Show help information", "", false, false);
}

void ArgumentParser::add_argument(const std::string &name,
                                  const std::string &short_name,
                                  const std::string &description,
                                  const std::string &default_value,
                                  bool required, bool has_value) {
    arguments_[name] = Argument(name, short_name, description, default_value,
                                required, has_value);
    if (!short_name.empty()) {
        arguments_[short_name] = arguments_[name];
    }

    if (!default_value.empty()) {
        parsed_values_[name] = default_value;
    }
}

void ArgumentParser::parse_args(int argc, char *argv[]) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];

        if (arg == "--help" || arg == "-h") {
            print_help();
            exit(0);
        }

        if (arg.find("--") == 0 && arg.find("=") != std::string::npos) {
            std::string key_value = parse_key_value(arg);
            size_t eq_pos = key_value.find("=");
            if (eq_pos != std::string::npos) {
                std::string key = key_value.substr(0, eq_pos);
                std::string value = key_value.substr(eq_pos + 1);

                bool found = false;
                for (const auto &pair : arguments_) {
                    if (pair.second.name == key) {
                        parsed_values_[key] = value;
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    std::cerr << "Unknown parameter: " << key << std::endl;
                    print_usage();
                    exit(1);
                }
            }
            continue;
        }

        if (arg.find("--") == 0) {
            std::string key = arg.substr(2);

            bool found = false;
            for (const auto &pair : arguments_) {
                if (pair.second.name == key) {
                    if (pair.second.has_value && i + 1 < argc) {
                        parsed_values_[key] = argv[++i];
                    } else if (!pair.second.has_value) {
                        parsed_values_[key] = "true";
                    } else {
                        std::cerr << "Parameter " << key << " requires a value"
                                  << std::endl;
                        exit(1);
                    }
                    found = true;
                    break;
                }
            }
            if (!found) {
                std::cerr << "Unknown parameter: " << key << std::endl;
                print_usage();
                exit(1);
            }
            continue;
        }

        if (arg.find("-") == 0 && arg.length() == 2) {
            std::string short_key = arg.substr(1);

            bool found = false;
            for (const auto &pair : arguments_) {
                if (pair.second.short_name == short_key) {
                    if (pair.second.has_value && i + 1 < argc) {
                        parsed_values_[pair.second.name] = argv[++i];
                    } else if (!pair.second.has_value) {
                        parsed_values_[pair.second.name] = "true";
                    } else {
                        std::cerr << "Parameter " << short_key
                                  << " requires a value" << std::endl;
                        exit(1);
                    }
                    found = true;
                    break;
                }
            }
            if (!found) {
                std::cerr << "Unknown parameter: " << short_key << std::endl;
                print_usage();
                exit(1);
            }
            continue;
        }

        std::cerr << "Unknown parameter format: " << arg << std::endl;
        print_usage();
        exit(1);
    }

    validate_required_args();
}

std::string ArgumentParser::parse_key_value(const std::string &arg) {
    if (arg.find("--") == 0) {
        return arg.substr(2);
    }
    return arg;
}

void ArgumentParser::validate_required_args() {
    for (const auto &pair : arguments_) {
        if (pair.second.required &&
            parsed_values_.find(pair.second.name) == parsed_values_.end()) {
            std::cerr << "Missing required parameter: " << pair.second.name
                      << std::endl;
            print_usage();
            exit(1);
        }
    }
}

std::string ArgumentParser::get_string(const std::string &name) const {
    auto it = parsed_values_.find(name);
    if (it != parsed_values_.end()) {
        return it->second;
    }

    auto arg_it = arguments_.find(name);
    if (arg_it != arguments_.end() && !arg_it->second.default_value.empty()) {
        return arg_it->second.default_value;
    }

    return "";
}

int ArgumentParser::get_int(const std::string &name) const {
    std::string value = get_string(name);
    if (value.empty()) {
        return 0;
    }

    try {
        return std::stoi(value);
    } catch (const std::exception &) {
        throw std::runtime_error("Cannot convert parameter " + name +
                                 " to integer: " + value);
    }
}

uint16_t ArgumentParser::get_uint16(const std::string &name) const {
    int value = get_int(name);
    if (value < 0 || value > 65535) {
        throw std::runtime_error(
            "Parameter " + name +
            " value out of range (0-65535): " + std::to_string(value));
    }
    return static_cast<uint16_t>(value);
}

bool ArgumentParser::get_bool(const std::string &name) const {
    std::string value = get_string(name);
    if (value.empty()) {
        return false;
    }

    std::transform(value.begin(), value.end(), value.begin(), ::tolower);
    return value == "true" || value == "1" || value == "yes" || value == "on";
}

bool ArgumentParser::has_argument(const std::string &name) const {
    return parsed_values_.find(name) != parsed_values_.end();
}

void ArgumentParser::print_help() const {
    std::cerr << program_description_ << std::endl;
    std::cerr << std::endl;
    print_usage();
    std::cerr << std::endl;
    std::cerr << "Parameters:" << std::endl;

    for (const auto &pair : arguments_) {
        if (pair.first == pair.second.name) {
            std::string arg_info = "  ";
            if (!pair.second.short_name.empty()) {
                arg_info += "-" + pair.second.short_name + ", ";
            }
            arg_info += "--" + pair.second.name;
            if (pair.second.has_value) {
                arg_info += "=VALUE";
            }
            if (pair.second.required) {
                arg_info += " (required)";
            }
            std::cerr << arg_info << std::endl;

            if (!pair.second.description.empty()) {
                std::cerr << "      " << pair.second.description << std::endl;
            }
            if (!pair.second.default_value.empty()) {
                std::cerr << "      Default: " << pair.second.default_value
                          << std::endl;
            }
            std::cerr << std::endl;
        }
    }
}

void ArgumentParser::print_usage() const {
    std::cout << "Usage: " << program_name_ << " [options]" << std::endl;
    std::cout << std::endl;
    std::cout << "Examples:" << std::endl;
    std::cout << "  " << program_name_ << " --port=1080 --host=127.0.0.1"
              << std::endl;
    std::cout << "  " << program_name_
              << " --port 1080 --host 127.0.0.1 --username admin" << std::endl;
    std::cout << "  " << program_name_
              << " -p 1080 -h 127.0.0.1 -u admin -w 123456" << std::endl;
}

} // namespace argparse
