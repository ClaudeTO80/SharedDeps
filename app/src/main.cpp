/// @file main.cpp
/// @brief WebUI front end for pedep: binds two backend functions and serves the page.
///
/// Usage:
///   pedep_gui [--port N] [--no-browser]
///
/// Without --no-browser the default browser opens the UI. With it, the server
/// prints its URL and runs until the process is stopped, which is what the
/// end-to-end test uses.

#include "analysis.hpp"
#include "json.hpp"

#include "webui.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>

namespace {

namespace fs = std::filesystem;

/// The single analysis session shown in the UI. WebUI may run callbacks from
/// several connection threads, so every access is serialised.
pedep::app::Session g_session;
std::mutex g_mutex;

/// @brief Returns an event string argument as std::string, or "" if absent.
std::string arg_string(webui_event_t* e, std::size_t index) {
    const char* s = webui_get_string_at(e, index);
    return s ? std::string(s) : std::string();
}

/// JavaScript: await pedep_analyze(path) -> JSON summary, or {"error": ...}.
void on_analyze(webui_event_t* e) {
    const std::string path = arg_string(e, 0);
    std::string body;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (path.empty()) {
            body = "{\"error\":\"empty path\"}";
        } else if (const auto err = g_session.analyze(fs::path(path))) {
            body = "{\"error\":" + pedep::app::json_quote(*err) + "}";
        } else {
            body = g_session.summary_json();
        }
    }
    webui_return_string(e, body.c_str());
}

/// JavaScript: await pedep_node(index) -> JSON node description.
void on_node(webui_event_t* e) {
    const auto index = static_cast<std::size_t>(webui_get_int(e));
    std::string body;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        body = g_session.node_json(index);
    }
    webui_return_string(e, body.c_str());
}

/// @return Directory that contains the executable, or the current directory on failure.
fs::path exe_dir(const char* argv0) {
    std::error_code ec;
    const fs::path p = fs::absolute(argv0, ec);
    return ec ? fs::current_path() : p.parent_path();
}

}  // namespace

int main(int argc, char** argv) {
    bool noBrowser = false;
    std::size_t port = 0;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--no-browser") == 0) {
            noBrowser = true;
        } else if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = static_cast<std::size_t>(std::strtoul(argv[++i], nullptr, 10));
        }
    }

    const fs::path web = exe_dir(argv[0]) / "web";
    if (!fs::is_directory(web)) {
        std::fprintf(stderr, "frontend folder not found: %s\n", web.string().c_str());
        return 1;
    }

    const std::size_t win = webui_new_window();
    webui_set_root_folder(win, web.string().c_str());
    webui_bind(win, "pedep_analyze", on_analyze);
    webui_bind(win, "pedep_node", on_node);
    if (port != 0) {
        webui_set_port(win, port);
    }

    if (noBrowser) {
        const char* url = webui_start_server(win, web.string().c_str());
        std::printf("pedep_gui listening at %s\n", url ? url : "(no url)");
        std::fflush(stdout);
    } else {
        webui_show(win, "index.html");
    }
    webui_wait();
    return 0;
}
