export module argparse;
import std.socks;

namespace argparse {

export class ArgumentParser {
  public:
    struct Argument {
        std::string name;
        std::string short_name;
        std::string description;
        std::string default_value;
        bool required;
        bool has_value;

        Argument() = default;

        Argument(const std::string &name, const std::string &short_name = "",
                 const std::string &description = "",
                 const std::string &default_value = "", bool required = false,
                 bool has_value = true)
            : name(name), short_name(short_name), description(description),
              default_value(default_value), required(required),
              has_value(has_value) {}
    };

  private:
    std::map<std::string, Argument> arguments_;
    std::map<std::string, std::string> parsed_values_;
    std::string program_name_;
    std::string program_description_;

  public:
    ArgumentParser(const std::string &program_name,
                   const std::string &description = "");

    void add_argument(const std::string &name,
                      const std::string &short_name = "",
                      const std::string &description = "",
                      const std::string &default_value = "",
                      bool required = false, bool has_value = true);

    void parse_args(int argc, char *argv[]);

    std::string get_string(const std::string &name) const;
    int get_int(const std::string &name) const;
    uint16_t get_uint16(const std::string &name) const;
    bool get_bool(const std::string &name) const;

    bool has_argument(const std::string &name) const;

    void print_help() const;

  private:
    std::string parse_key_value(const std::string &arg);
    void validate_required_args();
    void print_usage() const;
};

} // namespace argparse
