/*
 * AETOS Downloader — Communications Module Header
 * ──────────────────────────────────────────────────
 * HTTPS communication layer with redirector rotation,
 * browser-mimicking traffic patterns, and TLS verification.
 */

#ifndef AETOS_COMMS_H
#define AETOS_COMMS_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>


namespace aetos {
namespace comms {

// ─── HTTP Response Container
// ───────────────────────────────────────────────────
struct HttpResponse {
  long status_code;
  std::string body;
  std::string content_type;
  bool success;

  HttpResponse() : status_code(0), success(false) {}
};

// ─── Communication Manager
// ────────────────────────────────────────────────────
class CommsManager {
public:
  CommsManager();
  ~CommsManager();

  // Initialize libcurl and internal state. Must be called before any comms.
  bool initialize();

  // Attempt to establish a connection to a working redirector.
  // Rotates through the configured redirector list until one responds.
  // Returns true if a working redirector was found.
  bool connect_to_redirector();

  // Perform an HTTPS POST to the given endpoint path on the active redirector.
  // The path is appended to the active redirector's base URL.
  // Content-Type defaults to application/octet-stream.
  HttpResponse
  post(const std::string &endpoint, const std::vector<uint8_t> &body,
       const std::string &content_type = "application/octet-stream");

  // Perform an HTTPS GET to the given endpoint path.
  HttpResponse get(const std::string &endpoint);

  // Get the currently active redirector address.
  std::string get_active_redirector() const;

  // Force rotation to the next redirector in the list.
  void rotate_redirector();

  // Set a custom header that persists across requests.
  void set_persistent_header(const std::string &key, const std::string &value);

  // Clear all persistent headers.
  void clear_persistent_headers();

  // Shutdown and clean up all resources.
  void shutdown();

private:
  // Build the full URL for a given endpoint on the active redirector.
  std::string build_url(const std::string &endpoint) const;

  // Select a random User-Agent from the configured pool.
  std::string select_user_agent() const;

  // Apply browser-mimicking headers to a request.
  void apply_browser_headers(void *curl_handle) const;

  // Add randomized jitter delay between requests to avoid traffic patterns.
  void apply_request_jitter() const;

  // Internal state
  struct Impl;
  std::unique_ptr<Impl> pimpl_;
};

// ─── Utility
// ──────────────────────────────────────────────────────────────────

// Generate a unique agent ID based on hardware fingerprint.
// Combines: CPU model, hostname hash, MAC address, disk serial.
std::string generate_agent_id();

// URL-safe Base64 encode/decode
std::string base64_encode(const std::vector<uint8_t> &data);
std::vector<uint8_t> base64_decode(const std::string &encoded);

} // namespace comms
} // namespace aetos

#endif // AETOS_COMMS_H
