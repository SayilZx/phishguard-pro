# Unit tests for backend/url_extractor/
#
# Test cases:
#   - feature_extractor returns expected keys for a known phishing URL
#   - feature_extractor returns expected keys for a known legitimate URL
#   - whois_lookup handles an unregistered domain gracefully
#   - dns_checker returns False for a non-existent domain
