#include "types.h"
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <vector>

namespace DPI {

std::string FiveTuple::toString() const {
    std::ostringstream ss;
    
    // Format IP addresses
    auto formatIP = [](uint32_t ip) {
        std::ostringstream s;
        s << ((ip >> 0) & 0xFF) << "."
          << ((ip >> 8) & 0xFF) << "."
          << ((ip >> 16) & 0xFF) << "."
          << ((ip >> 24) & 0xFF);
        return s.str();
    };
    
    ss << formatIP(src_ip) << ":" << src_port
       << " -> "
       << formatIP(dst_ip) << ":" << dst_port
       << " (" << (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") << ")";
    
    return ss.str();
}

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN:    return "Unknown";
        case AppType::HTTP:       return "HTTP";
        case AppType::HTTPS:      return "HTTPS";
        case AppType::DNS:        return "DNS";
        case AppType::TLS:        return "TLS";
        case AppType::QUIC:       return "QUIC";
        case AppType::GOOGLE:     return "Google";
        case AppType::FACEBOOK:   return "Facebook";
        case AppType::YOUTUBE:    return "YouTube";
        case AppType::TWITTER:    return "Twitter/X";
        case AppType::INSTAGRAM:  return "Instagram";
        case AppType::NETFLIX:    return "Netflix";
        case AppType::AMAZON:     return "Amazon";
        case AppType::MICROSOFT:  return "Microsoft";
        case AppType::APPLE:      return "Apple";
        case AppType::WHATSAPP:   return "WhatsApp";
        case AppType::TELEGRAM:   return "Telegram";
        case AppType::TIKTOK:     return "TikTok";
        case AppType::SPOTIFY:    return "Spotify";
        case AppType::ZOOM:       return "Zoom";
        case AppType::DISCORD:    return "Discord";
        case AppType::GITHUB:     return "GitHub";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default:                  return "Unknown";
    }
}

std::string normalizeHost(std::string host) {
    std::transform(host.begin(), host.end(), host.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!host.empty() && host.back() == '.') host.pop_back();
    return host;
}

bool domainMatches(const std::string& host, const std::string& domain) {
    if (host.size() < domain.size()) return false;
    if (host.compare(host.size() - domain.size(), domain.size(), domain) != 0) return false;
    return host.size() == domain.size() || host[host.size() - domain.size() - 1] == '.';
}

namespace {

// Registered domains per app. Matched on label boundaries only.
const std::unordered_map<std::string, AppType>& domainTable() {
    static const std::unordered_map<std::string, AppType> table = [] {
        const std::pair<AppType, std::vector<const char*>> groups[] = {
            {AppType::GOOGLE,     {"google.com", "gstatic.com", "googleapis.com", "ggpht.com",
                                   "gvt1.com", "googleusercontent.com"}},
            {AppType::YOUTUBE,    {"youtube.com", "ytimg.com", "youtu.be", "googlevideo.com",
                                   "yt3.ggpht.com"}},
            {AppType::FACEBOOK,   {"facebook.com", "facebook.net", "fbcdn.net", "fb.com",
                                   "fbsbx.com", "meta.com"}},
            {AppType::INSTAGRAM,  {"instagram.com", "cdninstagram.com"}},
            {AppType::WHATSAPP,   {"whatsapp.com", "whatsapp.net", "wa.me"}},
            {AppType::TWITTER,    {"twitter.com", "twimg.com", "x.com", "t.co"}},
            {AppType::NETFLIX,    {"netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com"}},
            {AppType::AMAZON,     {"amazon.com", "amazonaws.com", "cloudfront.net",
                                   "media-amazon.com"}},
            {AppType::MICROSOFT,  {"microsoft.com", "msn.com", "office.com", "office.net",
                                   "azure.com", "live.com", "outlook.com", "bing.com",
                                   "windows.net"}},
            {AppType::APPLE,      {"apple.com", "icloud.com", "mzstatic.com"}},
            {AppType::TELEGRAM,   {"telegram.org", "t.me"}},
            {AppType::TIKTOK,     {"tiktok.com", "tiktokcdn.com", "musical.ly", "bytedance.com"}},
            {AppType::SPOTIFY,    {"spotify.com", "scdn.co"}},
            {AppType::ZOOM,       {"zoom.us", "zoom.com"}},
            {AppType::DISCORD,    {"discord.com", "discord.gg", "discordapp.com", "discordapp.net"}},
            {AppType::GITHUB,     {"github.com", "github.io", "githubusercontent.com"}},
            {AppType::CLOUDFLARE, {"cloudflare.com"}},
        };
        std::unordered_map<std::string, AppType> t;
        for (const auto& [app, domains] : groups) {
            for (const char* d : domains) t.emplace(d, app);
        }
        return t;
    }();
    return table;
}

} // namespace

// Longest registered suffix wins (yt3.ggpht.com -> YouTube, not Google).
AppType sniToAppType(const std::string& sni) {
    const std::string host = normalizeHost(sni);
    const auto& table = domainTable();
    for (size_t pos = 0; pos < host.size();) {
        auto it = table.find(host.substr(pos));
        if (it != table.end()) return it->second;
        size_t dot = host.find('.', pos);
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    return AppType::UNKNOWN;
}

} // namespace DPI
