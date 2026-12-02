// client.cpp
// Chat client with two threads:
//   main thread     : reads what YOU type and sends it
//   receiver thread : waits for server messages and prints them
// Two threads are needed because both waits (keyboard and network) block.
//
// Usage: ./chat_client [host] [port]

#include "net_utils.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <csignal>

#include <atomic>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <arpa/inet.h>
#include <netinet/in.h>

namespace {

bool g_connected = true;

void print(const std::string& s) {
    std::cout << s << std::endl;
}

// Resolve host name (e.g. "localhost") and connect. Returns fd or -1.
int connectTo(const std::string& host, const std::string& port) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(std::stoi(port)));   // port -> network byte order
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)      // "127.0.0.1" -> binary IP
        return -1;

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// Read a password from the console (typed text is visible).
std::string readPassword(const std::string& prompt) {
    std::cout << prompt << std::flush;
    std::string pw;
    std::getline(std::cin, pw);
    return pw;
}

// Turn protocol lines into something pleasant to read.
std::string pretty(const std::string& line) {
    auto starts = [&](const char* p) { return line.rfind(p, 0) == 0; };
    if (starts("MSG "))  return line.substr(4);
    if (starts("PM "))   return "[private] " + line.substr(3);
    if (starts("SYS "))  return "*** " + line.substr(4);
    if (starts("HIST ")) return "(history) " + line.substr(5);
    if (starts("ERR "))  return "!! " + line.substr(4);
    if (starts("OK "))   return line.substr(3);
    return line;
}

// Phase 1 (single-threaded): log in or register until success.
bool authenticate(int fd, net::LineReader& reader) {
    std::string line;
    if (!reader.readLine(line)) return false;    // welcome banner
    print(pretty(line));

    while (true) {
        std::cout << "\n1) Login  2) Register  3) Quit\n> " << std::flush;
        std::string choice;
        if (!std::getline(std::cin, choice) || choice == "3") {
            net::sendLine(fd, "QUIT");
            return false;
        }
        if (choice != "1" && choice != "2") continue;

        std::string user;
        std::cout << "Username: " << std::flush;
        std::getline(std::cin, user);
        std::string pass = readPassword("Password: ");

        if (choice == "2" && readPassword("Confirm password: ") != pass) {
            print("!! Passwords do not match");
            continue;
        }
        // Light client-side check; the SERVER does the real validation.
        if (user.find(' ') != std::string::npos || pass.find(' ') != std::string::npos ||
            user.empty() || pass.empty()) {
            print("!! Username and password cannot be empty or contain spaces");
            continue;
        }

        std::string cmd = (choice == "1" ? "LOGIN " : "REGISTER ");
        if (!net::sendLine(fd, cmd + user + " " + pass)) return false;
        if (!reader.readLine(line)) return false;
        print(pretty(line));
        if (choice == "1" && line.rfind("OK", 0) == 0) return true;
    }
}

} // namespace

int main(int argc, char* argv[]) {
    std::string host = argc > 1 ? argv[1] : "127.0.0.1";
    std::string port = argc > 2 ? argv[2] : "5555";
    std::signal(SIGPIPE, SIG_IGN);

    int fd = connectTo(host, port);
    if (fd < 0) {
        std::cerr << "Could not connect to " << host << ":" << port << "\n";
        return 1;
    }

    net::LineReader reader(fd);
    if (!authenticate(fd, reader)) {
        ::close(fd);
        return 0;
    }

    // Phase 2: hand the reader to a dedicated receiver thread.
    // From now on ONLY that thread reads from the socket.
    std::thread receiver([&reader] {
        std::string line;
        while (reader.readLine(line)) print(pretty(line));
        g_connected = false;
        print("*** Disconnected from server (press Enter to exit)");
    });

    // Main thread: keyboard -> server.
    std::string input;
    while (g_connected && std::getline(std::cin, input)) {
        if (!g_connected) break;
        if (input.empty()) continue;
        if (!net::sendLine(fd, input)) break;
        if (input == "/quit") break;
    }

    // Closing our sending side makes the server finish; that ends the receiver.
    ::shutdown(fd, SHUT_RDWR);
    receiver.join();      // always join threads you started
    ::close(fd);
    return 0;
}
