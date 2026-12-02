// server.cpp
// Multithreaded TCP chat server.
//
//  main thread : accept() loop - waits for new connections
//  1 thread per client : authenticates the client, then relays its messages
//
// Shared state (protected by mutexes):
//  - clients_ : who is online (socket fd -> username)
//  - log file : chat history on disk
//  - database : SQLite users table (mutex lives inside UserDatabase)
//
// Usage: ./chat_server [port] [db_path] [log_path]

#include "net_utils.hpp"
#include "validation.hpp"
#include "user_database.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <csignal>

#include <atomic>
#include <condition_variable>
#include <ctime>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace {

// Signal handlers can only safely touch very simple things, so these are globals.
std::atomic<bool> g_running{true};
std::atomic<int>  g_listenFd{-1};

void onSignal(int) {
    g_running = false;
    int fd = g_listenFd.load();
    if (fd >= 0) ::shutdown(fd, SHUT_RDWR);  // wakes up the blocked accept()
}

std::string timestamp() {
    std::time_t now = std::time(nullptr);
    std::tm tm{};
    localtime_r(&now, &tm);                  // thread-safe version of localtime
    std::ostringstream oss;
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    oss << buf;
    return oss.str();
}

constexpr int MAX_LOGIN_ATTEMPTS = 5;
constexpr std::size_t MAX_MESSAGE = 500;
constexpr std::size_t HISTORY_LINES = 10;

} // namespace

class ChatServer {
public:
    ChatServer(int port, const std::string& dbPath, const std::string& logPath)
        : port_(port), db_(dbPath), logPath_(logPath) {
        log_.open(logPath_, std::ios::app);  // append: never wipe old history
        if (!log_) throw std::runtime_error("Cannot open log file " + logPath_);
    }

    void run() {
        int listenFd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listenFd < 0) throw std::runtime_error("socket() failed");

        // Allow restarting the server immediately without "Address already in use".
        int yes = 1;
        ::setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);   // listen on all interfaces
        addr.sin_port = htons(static_cast<uint16_t>(port_)); // host -> network byte order

        if (::bind(listenFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
            throw std::runtime_error("bind() failed - is the port in use?");
        if (::listen(listenFd, SOMAXCONN) < 0)
            throw std::runtime_error("listen() failed");

        g_listenFd = listenFd;
        std::cout << "[server] listening on port " << port_ << " (Ctrl+C to stop)\n";

        while (g_running) {
            sockaddr_in clientAddr{};
            socklen_t len = sizeof(clientAddr);
            int clientFd = ::accept(listenFd, reinterpret_cast<sockaddr*>(&clientAddr), &len);
            if (clientFd < 0) {
                if (!g_running) break;   // we are shutting down
                continue;                // transient error, keep serving
            }

            // If a client stops reading, don't let send() block a thread forever.
            timeval tv{5, 0};
            ::setsockopt(clientFd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            char ip[INET_ADDRSTRLEN];
            ::inet_ntop(AF_INET, &clientAddr.sin_addr, ip, sizeof(ip));
            std::cout << "[server] connection from " << ip << ":" << ntohs(clientAddr.sin_port)
                      << " (fd " << clientFd << ")\n";

            {
                std::lock_guard<std::mutex> lock(clientsMtx_);
                allFds_.insert(clientFd);
            }
            ++activeThreads_;
            // One thread per client. detach(): the thread cleans up after itself;
            // we track it with activeThreads_ so shutdown can wait for it.
            std::thread(&ChatServer::handleClient, this, clientFd).detach();
        }

        ::close(listenFd);
        shutdownClients();
    }

private:
    int port_;
    UserDatabase db_;

    std::string logPath_;
    std::ofstream log_;
    std::mutex logMtx_;

    std::unordered_map<int, std::string> clients_;  // only AUTHENTICATED clients
    std::unordered_set<int> allFds_;                // every open connection (for shutdown)
    std::mutex clientsMtx_;

    std::atomic<int> activeThreads_{0};
    std::mutex doneMtx_;
    std::condition_variable doneCv_;

    // ---------- shared-state helpers ----------

    void writeLog(const std::string& entry) {
        std::lock_guard<std::mutex> lock(logMtx_);
        log_ << "[" << timestamp() << "] " << entry << '\n';
        log_.flush();   // make sure it's on disk even if we crash
    }

    // Read the last N chat lines from the log file (file input).
    std::deque<std::string> recentHistory() {
        std::lock_guard<std::mutex> lock(logMtx_);
        std::ifstream in(logPath_);
        std::deque<std::string> lines;
        std::string line;
        while (std::getline(in, line)) {
            if (line.find("] MSG ") == std::string::npos) continue;  // chat lines only
            lines.push_back(line);
            if (lines.size() > HISTORY_LINES) lines.pop_front();
        }
        return lines;
    }

    // Send to every logged-in client (optionally skipping one).
    void broadcast(const std::string& line, int exceptFd = -1) {
        std::lock_guard<std::mutex> lock(clientsMtx_);
        for (const auto& kv : clients_)
            if (kv.first != exceptFd) net::sendLine(kv.first, line);
    }

    bool sendToUser(const std::string& user, const std::string& line) {
        std::lock_guard<std::mutex> lock(clientsMtx_);
        for (const auto& kv : clients_)
            if (kv.second == user) return net::sendLine(kv.first, line);
        return false;
    }

    std::string onlineUsers() {
        std::lock_guard<std::mutex> lock(clientsMtx_);
        std::string list;
        for (const auto& kv : clients_) list += (list.empty() ? "" : ", ") + kv.second;
        return list;
    }

    // Atomically "check that user isn't online AND add them" in one locked step.
    bool addClient(int fd, const std::string& user) {
        std::lock_guard<std::mutex> lock(clientsMtx_);
        for (const auto& kv : clients_)
            if (kv.second == user) return false;
        clients_[fd] = user;
        return true;
    }

    void removeClient(int fd) {
        std::lock_guard<std::mutex> lock(clientsMtx_);
        clients_.erase(fd);
    }

    // ---------- per-client logic (runs in its own thread) ----------

    // Phase 1: REGISTER / LOGIN until success. Returns username or "" on failure.
    std::string authenticate(int fd, net::LineReader& reader) {
        net::sendLine(fd, "SYS Welcome! Commands: REGISTER <user> <pass> | LOGIN <user> <pass> | QUIT");
        int failures = 0;
        std::string line;

        while (g_running && reader.readLine(line)) {
            auto tok = validation::tokenize(line);
            if (tok.empty()) continue;
            const std::string& cmd = tok[0];

            if (cmd == "QUIT") return "";
            if ((cmd != "REGISTER" && cmd != "LOGIN") || tok.size() != 3) {
                net::sendLine(fd, "ERR Usage: REGISTER <user> <pass> or LOGIN <user> <pass>");
                continue;
            }
            const std::string& user = tok[1];
            const std::string& pass = tok[2];

            std::string why = validation::checkUsername(user);
            if (!why.empty()) {
                net::sendLine(fd, "ERR " + why);
                continue;
            }

            if (cmd == "REGISTER") {
                std::string why = validation::checkPassword(pass);
                if (!why.empty()) {
                    net::sendLine(fd, "ERR " + why);
                    continue;
                }
                switch (db_.registerUser(user, pass)) {
                    case AuthResult::Ok:
                        net::sendLine(fd, "OK Registered " + user + ". You can now LOGIN.");
                        std::cout << "[server] registered user " << user << "\n";
                        break;
                    case AuthResult::UserExists:
                        net::sendLine(fd, "ERR Username already taken");
                        break;
                    default:
                        net::sendLine(fd, "ERR Server error, try again");
                }
                continue;
            }

            // LOGIN
            AuthResult r = db_.verifyUser(user, pass);
            if (r == AuthResult::Ok) {
                if (!addClient(fd, user)) {
                    net::sendLine(fd, "ERR That user is already logged in");
                    continue;
                }
                net::sendLine(fd, "OK Logged in as " + user);
                return user;
            }
            if (r == AuthResult::DbError) {
                net::sendLine(fd, "ERR Server error, try again");
                continue;
            }
            // Same message for "no user" and "wrong password": don't reveal which usernames exist.
            net::sendLine(fd, "ERR Invalid username or password");
            if (++failures >= MAX_LOGIN_ATTEMPTS) {
                net::sendLine(fd, "ERR Too many failed attempts, goodbye");
                return "";
            }
        }
        return "";
    }

    // Phase 2: chat loop.
    void chat(int fd, net::LineReader& reader, const std::string& user) {
        for (const auto& h : recentHistory()) net::sendLine(fd, "HIST " + h);
        net::sendLine(fd, "SYS Type to chat. /users  /w <user> <msg>  /quit");
        broadcast("SYS " + user + " joined the chat", fd);
        writeLog("JOIN " + user);

        std::string line;
        while (g_running && reader.readLine(line)) {
            if (line.empty()) continue;
            if (line.size() > MAX_MESSAGE) {
                net::sendLine(fd, "ERR Message too long (max " + std::to_string(MAX_MESSAGE) + ")");
                continue;
            }
            if (line == "/quit") break;
            if (line == "/users") {
                net::sendLine(fd, "SYS Online: " + onlineUsers());
                continue;
            }
            if (line.rfind("/w ", 0) == 0) {           // private message
                std::istringstream iss(line.substr(3));
                std::string target, text;
                iss >> target;
                std::getline(iss >> std::ws, text);    // the rest of the line
                if (target.empty() || text.empty()) {
                    net::sendLine(fd, "ERR Usage: /w <user> <msg>");
                    continue;
                }
                if (sendToUser(target, "PM " + user + ": " + text))
                    net::sendLine(fd, "SYS (to " + target + ") " + text);
                else
                    net::sendLine(fd, "ERR " + target + " is not online");
                continue;
            }
            std::string msg = "MSG " + user + ": " + line;
            writeLog(msg);
            broadcast(msg);   // including the sender, so everyone sees the same order
        }
    }

    void handleClient(int fd) {
        net::LineReader reader(fd);
        std::string user = authenticate(fd, reader);
        if (!user.empty()) {
            std::cout << "[server] " << user << " logged in (fd " << fd << ")\n";
            chat(fd, reader, user);
            removeClient(fd);
            broadcast("SYS " + user + " left the chat");
            writeLog("LEAVE " + user);
            std::cout << "[server] " << user << " disconnected\n";
        }
        {
            std::lock_guard<std::mutex> lock(clientsMtx_);
            allFds_.erase(fd);       // remove BEFORE close, so the fd number can't be reused under us
        }
        ::close(fd);

        // Tell the shutdown code one more thread has finished.
        if (--activeThreads_ == 0) {
            std::lock_guard<std::mutex> lock(doneMtx_);
            doneCv_.notify_all();
        }
    }

    // Graceful shutdown: kick every connection so blocked recv() calls return,
    // then wait for all client threads to finish (they use `this`, so we must
    // not destroy the server while any of them is still running).
    void shutdownClients() {
        std::cout << "\n[server] shutting down...\n";
        {
            std::lock_guard<std::mutex> lock(clientsMtx_);
            for (int fd : allFds_) {
                net::sendLine(fd, "SYS Server is shutting down");
                ::shutdown(fd, SHUT_RDWR);
            }
        }
        std::unique_lock<std::mutex> lock(doneMtx_);
        doneCv_.wait(lock, [this] { return activeThreads_ == 0; });
        std::cout << "[server] bye\n";
    }
};

int main(int argc, char* argv[]) {
    int port            = argc > 1 ? std::stoi(argv[1]) : 5555;
    std::string dbPath  = argc > 2 ? argv[2] : "chat_users.db";
    std::string logPath = argc > 3 ? argv[3] : "chat_log.txt";

    // Install Ctrl+C / kill handler. No SA_RESTART, so blocking calls get interrupted.
    struct sigaction sa{};
    sa.sa_handler = onSignal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    std::signal(SIGPIPE, SIG_IGN);   // belt and braces alongside MSG_NOSIGNAL

    try {
        ChatServer server(port, dbPath, logPath);
        server.run();
    } catch (const std::exception& e) {
        std::cerr << "[server] fatal: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
