// net_utils.hpp
// Small helpers shared by the server and the client.
//
// TCP is a *byte stream*, not a message stream. One send() of "hello\n"
// may arrive as "hel" + "lo\n", and two sends may arrive glued together.
// So we need two things:
//   1. sendAll()   - keep calling send() until every byte is written.
//   2. LineReader  - buffer incoming bytes and hand out complete lines.
// Our protocol is simple: every message is one line ending with '\n'.
#pragma once

#include <string>
#include <sys/socket.h>
#include <sys/types.h>
#include <cerrno>

namespace net {

// Upper bound on a single line, so a misbehaving peer can't make us
// buffer gigabytes of data that never contains a newline.
constexpr std::size_t MAX_LINE = 4096;

// Send the whole string. Returns false if the connection is broken.
inline bool sendAll(int fd, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        // MSG_NOSIGNAL: if the peer has closed the socket, return an error
        // (EPIPE) instead of killing our whole process with SIGPIPE.
        ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;   // interrupted by a signal: retry
            return false;
        }
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

// Convenience: send one protocol line (adds the trailing '\n').
inline bool sendLine(int fd, const std::string& line) {
    return sendAll(fd, line + "\n");
}

// Turns a byte stream into a sequence of lines.
class LineReader {
public:
    explicit LineReader(int fd) : fd_(fd) {}

    // Blocks until a full line is available.
    // Returns false when the connection is closed, errors, or the line is too long.
    bool readLine(std::string& out) {
        while (true) {
            // Do we already have a complete line in the buffer?
            std::size_t pos = buffer_.find('\n');
            if (pos != std::string::npos) {
                out = buffer_.substr(0, pos);
                buffer_.erase(0, pos + 1);
                if (!out.empty() && out.back() == '\r') out.pop_back(); // tolerate telnet/nc CRLF
                return true;
            }
            if (buffer_.size() > MAX_LINE) return false;  // protect memory

            char chunk[1024];
            ssize_t n = ::recv(fd_, chunk, sizeof(chunk), 0);
            if (n == 0) return false;                     // peer closed connection
            if (n < 0) {
                if (errno == EINTR) continue;
                return false;                             // real error
            }
            buffer_.append(chunk, static_cast<std::size_t>(n));
        }
    }

private:
    int fd_;
    std::string buffer_;
};

} // namespace net
